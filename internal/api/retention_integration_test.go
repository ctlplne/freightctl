//go:build integration

package api

import (
	"encoding/json"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/audit"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
)

// TestRetentionHTTPSNamesEachRefusalAndDeletesOnce drives policy, hold,
// deletion and download over real HTTPS and PostgreSQL, checking that each
// refusal tells the caller what to do next and that replay is exact.
func TestRetentionHTTPSNamesEachRefusalAndDeletesOnce(t *testing.T) {
	service, scope, admin, _ := browserAPI(t, time.Minute)
	server := httptest.NewTLSServer(New(service, &audit.Service{DB: service.DB}))
	t.Cleanup(server.Close)
	server.Client().Timeout = 10 * time.Second
	base := "/v1/tenants/" + scope.Tenant + "/partners/" + scope.Partner
	bearer := func(key string) map[string]string {
		h := map[string]string{"Authorization": "Bearer " + string(admin.Bytes)}
		if key != "" {
			h["Idempotency-Key"] = key
		}
		return h
	}

	_, raw := exchangeAPIRequest(t, server, "GET", base+"/retention/policy", nil, bearer(""), nil, 200)
	if string(raw) != "null\n" {
		t.Fatalf("unset policy: %s", raw)
	}
	_, raw = exchangeAPIRequest(t, server, "PUT", base+"/retention/policy", nil, bearer("api-policy-1"), []byte(`{"expected_revision":0,"minimum_seconds":0,"expire_after_seconds":null}`), 200)
	var result store.RetentionResult
	if json.Unmarshal(raw, &result) != nil || result.Policy == nil || result.Policy.Revision != 1 {
		t.Fatalf("policy: %s", raw)
	}
	exchangeAPIRequest(t, server, "PUT", base+"/retention/policy", nil, bearer("api-policy-1"), []byte(`{"expected_revision":0,"minimum_seconds":60,"expire_after_seconds":null}`), 409)
	exchangeAPIRequest(t, server, "PUT", base+"/retention/policy", nil, bearer("api-policy-bad"), []byte(`{"expected_revision":1,"minimum_seconds":0,"surprise":true}`), 400)

	data := []byte("retention over https")
	headers := bearer("api-upload")
	headers["X-File-Size"] = strconv.Itoa(len(data))
	headers["X-Content-SHA256"] = secure.Digest(data)
	_, raw = exchangeAPIRequest(t, server, "POST", base+"/files", nil, headers, data, 201)
	var uploaded struct {
		File store.File `json:"file"`
	}
	if json.Unmarshal(raw, &uploaded) != nil || uploaded.File.ID == "" {
		t.Fatalf("upload: %s", raw)
	}
	file := base + "/files/" + uploaded.File.ID

	_, raw = exchangeAPIRequest(t, server, "POST", file+"/legal-holds", nil, bearer("api-hold"), []byte(`{"case_reference":"MATTER-42"}`), 200)
	if json.Unmarshal(raw, &result) != nil || result.Hold == nil {
		t.Fatalf("hold: %s", raw)
	}
	hold := result.Hold.ID
	_, raw = exchangeAPIRequest(t, server, "POST", file+"/deletion", nil, bearer("api-delete-held"), []byte(`{"reason":"operator"}`), 409)
	if string(raw) != `{"error":"legal_hold_active"}`+"\n" {
		t.Fatalf("held refusal: %s", raw)
	}
	exchangeAPIRequest(t, server, "POST", base+"/legal-holds/"+hold+"/release", nil, bearer("api-release"), nil, 200)

	_, raw = exchangeAPIRequest(t, server, "POST", file+"/deletion", nil, bearer("api-delete"), []byte(`{"reason":"operator"}`), 200)
	if json.Unmarshal(raw, &result) != nil || result.Deletion == nil || result.Deletion.State != "deleted" || result.Deletion.ObjectCount != 1 {
		t.Fatalf("deletion: %s", raw)
	}
	_, raw = exchangeAPIRequest(t, server, "POST", file+"/deletion", nil, bearer("api-delete"), []byte(`{"reason":"operator"}`), 200)
	if json.Unmarshal(raw, &result) != nil || !result.Replayed {
		t.Fatalf("deletion replay: %s", raw)
	}
	_, raw = exchangeAPIRequest(t, server, "GET", file, nil, bearer(""), nil, 410)
	if string(raw) != `{"error":"file_bytes_deleted"}`+"\n" {
		t.Fatalf("download of deleted bytes: %s", raw)
	}
	_, raw = exchangeAPIRequest(t, server, "GET", file+"/retention", nil, bearer(""), nil, 200)
	var view store.FileRetention
	if json.Unmarshal(raw, &view) != nil || view.State != "deleted" || view.SHA256 != secure.Digest(data) {
		t.Fatalf("evidence after deletion: %s", raw)
	}

	cookie, csrf := loginBrowser(t, server, scope, admin)
	reader, _ := exchangeAPIParticipant(t, server, base, cookie, csrf, []string{"read", "list"})
	readerHeaders := map[string]string{"Authorization": "Bearer " + string(reader.Bytes), "Idempotency-Key": "reader-sweep"}
	exchangeAPIRequest(t, server, "POST", base+"/retention/sweep", nil, readerHeaders, []byte(`{"limit":5}`), 403)
	exchangeAPIRequest(t, server, "GET", base+"/retention/policy", nil, nil, nil, 401)
}

// TestDeletionLedgerOverHTTPSPagesAndReappliesExactBytes exports the ledger
// page by page and re-applies one batch over real HTTPS and PostgreSQL. A
// present file named with its exact size and SHA-256 stands in for bytes a
// restore brought back; F666 drives the same call after a real pg_restore.
func TestDeletionLedgerOverHTTPSPagesAndReappliesExactBytes(t *testing.T) {
	service, scope, admin, browser := browserAPI(t, time.Minute)
	server := httptest.NewTLSServer(New(service, &audit.Service{DB: service.DB}))
	t.Cleanup(server.Close)
	server.Client().Timeout = 10 * time.Second
	base := "/v1/tenants/" + scope.Tenant + "/partners/" + scope.Partner
	bearer := func(key string) map[string]string {
		h := map[string]string{"Authorization": "Bearer " + string(admin.Bytes)}
		if key != "" {
			h["Idempotency-Key"] = key
		}
		return h
	}
	upload := func(body string) store.File {
		t.Helper()
		data := []byte(body)
		headers := bearer("ledger-upload-" + secure.Digest(data)[:16])
		headers["X-File-Size"] = strconv.Itoa(len(data))
		headers["X-Content-SHA256"] = secure.Digest(data)
		_, raw := exchangeAPIRequest(t, server, "POST", base+"/files", nil, headers, data, 201)
		var uploaded struct {
			File store.File `json:"file"`
		}
		if json.Unmarshal(raw, &uploaded) != nil || uploaded.File.ID == "" {
			t.Fatalf("upload: %s", raw)
		}
		return uploaded.File
	}
	gone1, gone2, back, other := upload("ledger gone one"), upload("ledger gone two"), upload("ledger restored"), upload("ledger other bytes")
	for _, f := range []store.File{gone1, gone2} {
		exchangeAPIRequest(t, server, "POST", base+"/files/"+f.ID+"/deletion", nil, bearer("ledger-delete-"+f.ID), []byte(`{"reason":"operator"}`), 200)
	}

	// Paging: limit 1 walks both tombstones in file ID order, then stops.
	var all []store.DeletionLedgerEntry
	for after, pages := "", 0; ; pages++ {
		path := base + "/retention/deletion-ledger?limit=1"
		if after != "" {
			path += "&after=" + after
		}
		_, raw := exchangeAPIRequest(t, server, "GET", path, nil, bearer(""), nil, 200)
		var page store.DeletionLedgerPage
		if json.Unmarshal(raw, &page) != nil || len(page.Entries) != 1 || pages > 2 {
			t.Fatalf("ledger page: %s", raw)
		}
		all = append(all, page.Entries...)
		if after = page.Next; after == "" {
			break
		}
	}
	if len(all) != 2 || all[0].FileID >= all[1].FileID {
		t.Fatalf("ledger order: %+v", all)
	}
	for _, e := range all {
		want := gone1
		if e.FileID == gone2.ID {
			want = gone2
		}
		if (e.FileID != gone1.ID && e.FileID != gone2.ID) || e.Size != want.Size || e.SHA256 != want.SHA256 || e.State != "deleted" || e.Reason != "operator" || e.CompletedAt == nil {
			t.Fatalf("ledger entry does not name the deleted bytes: %+v", e)
		}
	}
	for _, bad := range []string{"?limit=0", "?limit=1001", "?limit=01", "?after=", "?after=nope", "?limit=1&limit=2", "?surprise=1"} {
		exchangeAPIRequest(t, server, "GET", base+"/retention/deletion-ledger"+bad, nil, bearer(""), nil, 400)
	}

	entry := func(id string, size int64, sha string) string {
		return `{"file_id":"` + id + `","size_bytes":` + strconv.FormatInt(size, 10) + `,"sha256":"` + sha + `"}`
	}
	batch := `{"entries":[` + entry(gone1.ID, gone1.Size, gone1.SHA256) + "," + entry(back.ID, back.Size, back.SHA256) + "," +
		entry(other.ID, other.Size, gone2.SHA256) + "," + entry(secure.NewID(), 1, gone1.SHA256) + `]}`
	_, raw := exchangeAPIRequest(t, server, "POST", base+"/retention/deletion-ledger/reapply", nil, bearer("ledger-reapply"), []byte(batch), 200)
	var result struct {
		Outcomes map[string]string `json:"outcomes"`
		Deleted  int               `json:"deleted"`
	}
	if json.Unmarshal(raw, &result) != nil || result.Deleted != 1 || len(result.Outcomes) != 4 || result.Outcomes[gone1.ID] != "already_deleted" ||
		result.Outcomes[back.ID] != "deleted" || result.Outcomes[other.ID] != "digest_mismatch" {
		t.Fatalf("reapply: %s", raw)
	}
	exchangeAPIRequest(t, server, "GET", base+"/files/"+back.ID, nil, bearer(""), nil, 410)
	exchangeAPIRequest(t, server, "GET", base+"/files/"+other.ID, nil, bearer(""), nil, 200)
	_, raw = exchangeAPIRequest(t, server, "POST", base+"/retention/deletion-ledger/reapply", nil, bearer("ledger-reapply"), []byte(batch), 200)
	if json.Unmarshal(raw, &result) != nil || result.Deleted != 0 || result.Outcomes[back.ID] != "already_deleted" {
		t.Fatalf("second reapply: %s", raw)
	}

	// Refusals before any file is touched: duplicate IDs, extra fields, an
	// empty or oversized batch, and a missing key prefix.
	dup := `{"entries":[` + entry(other.ID, other.Size, other.SHA256) + "," + entry(other.ID, other.Size, other.SHA256) + `]}`
	extra := `{"entries":[{"file_id":"` + other.ID + `","size_bytes":1,"sha256":"` + other.SHA256 + `","state":"deleted"}]}`
	var big []string
	for range maxLedgerReapplyBatch + 1 {
		big = append(big, entry(secure.NewID(), 1, other.SHA256))
	}
	oversized := `{"entries":[` + strings.Join(big, ",") + `]}`
	if len(oversized) > 32<<10 {
		t.Fatal("oversized fixture should be refused by the batch bound, not the byte bound")
	}
	for _, body := range []string{dup, extra, `{"entries":[]}`, oversized} {
		exchangeAPIRequest(t, server, "POST", base+"/retention/deletion-ledger/reapply", nil, bearer("ledger-refused"), []byte(body), 400)
	}
	exchangeAPIRequest(t, server, "POST", base+"/retention/deletion-ledger/reapply", nil, bearer(""), []byte(`{"entries":[`+entry(other.ID, other.Size, other.SHA256)+`]}`), 400)
	exchangeAPIRequest(t, server, "GET", base+"/files/"+other.ID, nil, bearer(""), nil, 200)

	// Authority comes from the caller's own credential: listing needs root
	// admin, inspect or audit_read; deleting needs admin and manage_paths.
	cookie, csrf := loginBrowser(t, browser, scope, admin)
	plain, _ := exchangeAPIParticipant(t, browser, base, cookie, csrf, []string{"read", "list"})
	inspector, _ := exchangeAPIParticipant(t, browser, base, cookie, csrf, []string{"read", "list", "inspect"})
	as := func(token *secure.Secret, key string) map[string]string {
		h := map[string]string{"Authorization": "Bearer " + string(token.Bytes)}
		if key != "" {
			h["Idempotency-Key"] = key
		}
		return h
	}
	exchangeAPIRequest(t, server, "GET", base+"/retention/deletion-ledger", nil, as(plain, ""), nil, 403)
	exchangeAPIRequest(t, server, "GET", base+"/retention/deletion-ledger", nil, as(inspector, ""), nil, 200)
	exchangeAPIRequest(t, server, "POST", base+"/retention/deletion-ledger/reapply", nil, as(inspector, "ledger-inspector"), []byte(`{"entries":[`+entry(other.ID, other.Size, other.SHA256)+`]}`), 403)
	exchangeAPIRequest(t, server, "GET", base+"/files/"+other.ID, nil, bearer(""), nil, 200)
}

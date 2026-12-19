//go:build integration

package api

import (
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"net/url"
	"strconv"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/audit"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/store"
)

// TestFileRevisionHistoryOverHTTPS lists what a path has held. Three
// uploads to /reports/q.csv publish three revisions; retention then deletes
// the oldest one's bytes. GET namespace/revisions answers all three, newest
// first, each with its size, SHA-256, publishing account and time, only the
// newest marked current and the oldest marked bytes_deleted, with the entry
// as it is now. It needs what reading the file needs: an account confined
// to another folder is told there is nothing there, one without the read
// permission is refused, so is a reader once the file is owner-only, a
// folder has no revisions, and a malformed selector is named.
func TestFileRevisionHistoryOverHTTPS(t *testing.T) {
	service, scope, admin, _ := browserAPI(t, time.Minute)
	ctx := t.Context()
	server := httptest.NewTLSServer(New(service, &audit.Service{DB: service.DB}))
	t.Cleanup(server.Close)
	server.Client().Timeout = 10 * time.Second
	base := "/v1/tenants/" + scope.Tenant + "/partners/" + scope.Partner
	bearer := func(token []byte, key string) map[string]string {
		h := map[string]string{"Authorization": "Bearer " + string(token)}
		if key != "" {
			h["Idempotency-Key"] = key
		}
		return h
	}
	identity, err := service.DB.Identity(ctx, scope)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = service.MakeDirectoryIfAbsent(ctx, scope, "revision-history-folder", "/reports"); err != nil {
		t.Fatal(err)
	}
	contents := [][]byte{[]byte("quarter;total\nq1;10\n"), []byte("quarter;total\nq1;10\nq2;12\n"), []byte("quarter;total\nq1;10\nq2;12\nq3;9\n")}
	var published []*store.File
	for i, data := range contents {
		target := custody.UploadTarget{Path: "/reports/q.csv", RequireAbsent: i == 0}
		if i > 0 {
			entry, err := service.StatPath(ctx, scope, "/reports/q.csv")
			if err != nil {
				t.Fatal(err)
			}
			target.ExpectedRevision = &entry.Revision
		}
		file, _, err := service.AcceptAt(ctx, scope, "revision-history-"+strconv.Itoa(i), int64(len(data)), secure.Digest(data), bytes.NewReader(data), target)
		if err != nil {
			t.Fatal(err)
		}
		published = append(published, file)
	}
	// Retention deletes the oldest revision's bytes; its record stays.
	exchangeAPIRequest(t, server, "PUT", base+"/retention/policy", nil, bearer(admin.Bytes, "revision-history-policy"), []byte(`{"expected_revision":0,"minimum_seconds":0,"expire_after_seconds":null}`), 200)
	exchangeAPIRequest(t, server, "POST", base+"/files/"+published[0].ID+"/deletion", nil, bearer(admin.Bytes, "revision-history-delete"), []byte(`{"reason":"operator"}`), 200)

	history := func(token []byte, path string, want int) []byte {
		t.Helper()
		_, raw := exchangeAPIRequest(t, server, "GET", base+"/namespace/revisions?path="+url.QueryEscape(path), nil, bearer(token, ""), nil, want)
		return raw
	}
	var h custody.EntryRevisionHistory
	if err = json.Unmarshal(history(admin.Bytes, "/reports/q.csv", 200), &h); err != nil {
		t.Fatal(err)
	}
	if h.Profile != "namespace-revisions-v1" || h.Entry.Path != "/reports/q.csv" || h.Entry.Kind != "file" || h.Entry.FileID != published[2].ID || h.Truncated || len(h.Revisions) != 3 {
		t.Fatalf("history: %+v", h)
	}
	for i, r := range h.Revisions {
		want := published[2-i]
		if r.RevisionID != want.ID || r.SHA256 != want.SHA256 || r.SizeBytes != want.Size || r.PublishedBy != identity.Actor || r.Current != (i == 0) ||
			r.BytesDeleted != (i == 2) || r.PublishedAt.IsZero() || r.PublishedAt.Location() != time.UTC || i > 0 && r.EntryRevision >= h.Revisions[i-1].EntryRevision {
			t.Fatalf("revision %d: %+v", i, r)
		}
	}

	refused := func(raw []byte, code string) {
		t.Helper()
		var e map[string]string
		if json.Unmarshal(raw, &e) != nil || e["error"] != code {
			t.Fatalf("refusal %s, want %s", raw, code)
		}
	}
	refused(history(admin.Bytes, "/reports", 409), "operation_state_conflict")
	refused(history(admin.Bytes, "/reports/missing.csv", 404), "not_found")
	refused(history(admin.Bytes, "reports/q.csv", 400), "invalid_virtual_path")
	_, raw := exchangeAPIRequest(t, server, "GET", base+"/namespace/revisions?path=/reports/q.csv&path=/reports/q.csv", nil, bearer(admin.Bytes, ""), nil, 400)
	refused(raw, "invalid_namespace_revision_query")
	account := func(label, root string, permissions []string) []byte {
		t.Helper()
		token := []byte(secure.Digest([]byte("revision history " + label + secure.NewID())))
		if _, err := service.DB.ChangeAccount(ctx, scope, "revision-history-"+label, store.AccountCommand{Operation: "create", ID: secure.NewID(), CredentialHash: secure.Digest(token),
			Policy: &store.AccountPolicy{Label: label, Root: root, Permissions: permissions}}); err != nil {
			t.Fatal(err)
		}
		return token
	}
	if _, err = service.MakeDirectoryIfAbsent(ctx, scope, "revision-history-other", "/other"); err != nil {
		t.Fatal(err)
	}
	refused(history(account("elsewhere", "/other", []string{"read", "list"}), "/reports/q.csv", 404), "not_found")
	refused(history(account("writer", "/", []string{"write", "list"}), "/reports/q.csv", 403), "permission_denied")
	// The file's own read bit counts too: owner-only, another reader is refused.
	reader := account("reader", "/", []string{"read", "list"})
	history(reader, "/reports/q.csv", 200)
	current, err := service.StatPath(ctx, scope, "/reports/q.csv")
	if err != nil {
		t.Fatal(err)
	}
	ownerOnly := uint32(0o600)
	if _, err = service.PathCommand(ctx, scope, "revision-history-owner-only", store.PathCommand{Operation: "setstat", Path: "/reports/q.csv", Mode: &ownerOnly, ExpectedRevision: &current.Revision}); err != nil {
		t.Fatal(err)
	}
	refused(history(reader, "/reports/q.csv", 403), "permission_denied")
	t.Logf("three revisions listed newest first, the oldest with its bytes deleted; folder, missing, malformed, confined and unpermitted reads refused")
}

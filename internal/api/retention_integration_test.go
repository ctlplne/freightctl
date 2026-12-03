//go:build integration

package api

import (
	"encoding/json"
	"net/http/httptest"
	"strconv"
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

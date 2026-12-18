//go:build integration

package api

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
)

// TestAccountTemplatesOverHTTPSRefuseByNameAndMakeExactAccounts drives the
// account template routes over real HTTPS on real PostgreSQL: a reader is
// refused, bad templates and bodies are refused by name, a template makes
// an account with its own home folder exactly once per Idempotency-Key, a
// stale or retired template makes nothing, and the new credential signs in
// to exactly the home folder with exactly the template's permissions.
func TestAccountTemplatesOverHTTPSRefuseByNameAndMakeExactAccounts(t *testing.T) {
	service, scope, admin, server := browserAPI(t, time.Minute)
	base := "/v1/tenants/" + scope.Tenant + "/partners/" + scope.Partner
	as := func(token []byte, key string) map[string]string {
		h := map[string]string{"Authorization": "Bearer " + string(token), "Content-Type": "application/json"}
		if key != "" {
			h["Idempotency-Key"] = key
		}
		return h
	}
	call := func(token []byte, method, path, key string, body any, want int) map[string]any {
		t.Helper()
		var raw []byte
		switch b := body.(type) {
		case nil:
		case string:
			raw = []byte(b)
		default:
			raw, _ = json.Marshal(b)
		}
		_, out := exchangeAPIRequest(t, server, method, base+path, nil, as(token, key), raw, want)
		var decoded map[string]any
		if err := json.Unmarshal(out, &decoded); err != nil {
			t.Fatalf("%s %s answered %d with non-JSON", method, path, want)
		}
		return decoded
	}
	refused := func(out map[string]any, code string) {
		t.Helper()
		if out["error"] != code {
			t.Fatalf("refusal %v, want %s", out, code)
		}
	}
	if _, err := service.PathCommand(t.Context(), scope, "https-template-mkdir", store.PathCommand{Operation: "mkdir", Path: "/partners"}); err != nil {
		t.Fatal(err)
	}
	reader := []byte(secure.Digest([]byte("account template reader " + secure.NewID())))
	if _, err := service.DB.ChangeAccount(t.Context(), scope, "https-template-reader", store.AccountCommand{Operation: "create", ID: secure.NewID(), CredentialHash: secure.Digest(reader),
		Policy: &store.AccountPolicy{Label: "reader", Root: "/", Permissions: []string{"read", "list"}}}); err != nil {
		t.Fatal(err)
	}
	if out := call(admin.Bytes, "GET", "/account-templates", "", nil, 200); len(out["templates"].([]any)) != 0 || out["limit"] != float64(200) {
		t.Fatal("empty list", out)
	}
	refused(call(reader, "GET", "/account-templates", "", nil, 403), "permission_denied")

	id := secure.NewID()
	template := map[string]any{"label": "Partner uploader", "namespace_root": "/partners", "home_folders": true, "permissions": []string{"write", "list", "read"}, "lifetime_days": 30}
	create := map[string]any{"operation": "create", "id": id, "expected_revision": 0, "template": template}
	refused(call(reader, "POST", "/account-templates", "", create, 403), "permission_denied")
	for name, body := range map[string]any{
		"no permissions":   map[string]any{"operation": "create", "id": id, "expected_revision": 0, "template": map[string]any{"label": "x", "namespace_root": "/partners", "home_folders": false, "permissions": []string{}, "lifetime_days": nil}},
		"a relative root":  map[string]any{"operation": "create", "id": id, "expected_revision": 0, "template": map[string]any{"label": "x", "namespace_root": "partners", "home_folders": false, "permissions": []string{"read"}, "lifetime_days": nil}},
		"too long a life":  map[string]any{"operation": "create", "id": id, "expected_revision": 0, "template": map[string]any{"label": "x", "namespace_root": "/partners", "home_folders": false, "permissions": []string{"read"}, "lifetime_days": 3651}},
		"an unknown field": map[string]any{"operation": "create", "id": id, "expected_revision": 0, "template": template, "extra": true},
		"an unknown verb":  map[string]any{"operation": "delete", "id": id, "expected_revision": 0},
		"oversize":         `{"operation":"create","id":"` + id + `","expected_revision":0,"template":{"label":"` + strings.Repeat("a", 5000) + `"}}`,
		"not JSON":         `{"operation":`,
	} {
		if out := call(admin.Bytes, "POST", "/account-templates", "", body, 400); out["error"] != "invalid_account_template" {
			t.Fatalf("%s answered %v", name, out)
		}
	}
	out := call(admin.Bytes, "POST", "/account-templates", "", create, 200)
	saved := out["template"].(map[string]any)
	if out["replayed"] != false || saved["revision"] != float64(1) || strings.Join(toStrings(saved["permissions"]), ",") != "list,read,write" {
		t.Fatal("create", out)
	}
	if out = call(admin.Bytes, "POST", "/account-templates", "", create, 200); out["replayed"] != true {
		t.Fatal("a retried create was not a replay", out)
	}
	refused(call(admin.Bytes, "POST", "/account-templates", "", map[string]any{"operation": "create", "id": secure.NewID(), "expected_revision": 0, "template": template}, 409), "path_exists")

	newToken := []byte(secure.Digest([]byte("account template new person " + secure.NewID())))
	accountID := secure.NewID()
	request := map[string]any{"template_revision": 1, "id": accountID, "label": "Dana Supplier (EU)", "credential_sha256": secure.Digest(newToken)}
	refused(call(reader, "POST", "/account-templates/"+id+"/accounts", "https-template-a1", request, 403), "permission_denied")
	refused(call(admin.Bytes, "POST", "/account-templates/"+id+"/accounts", "", request, 400), "invalid_account_template")
	refused(call(admin.Bytes, "POST", "/account-templates/"+secure.NewID()+"/accounts", "https-template-a0", request, 404), "account_template_not_found")
	refused(call(admin.Bytes, "POST", "/account-templates/"+id+"/accounts", "https-template-a2", map[string]any{"template_revision": 1, "id": secure.NewID(), "label": "!!!", "credential_sha256": secure.Digest(newToken)}, 400), "invalid_account_template")
	made := call(admin.Bytes, "POST", "/account-templates/"+id+"/accounts", "https-template-a1", request, 201)
	account := made["account"].(map[string]any)
	if made["home_folder"] != "/partners/dana-supplier-eu" || account["namespace_root"] != "/partners/dana-supplier-eu" || account["id"] != accountID || made["template_revision"] != float64(1) ||
		strings.Join(toStrings(account["permissions"]), ",") != "list,read,write" {
		t.Fatal("made", made)
	}
	if expires, err := time.Parse(time.RFC3339Nano, account["expires_at"].(string)); err != nil || expires.Before(time.Now().Add(29*24*time.Hour)) || expires.After(time.Now().Add(31*24*time.Hour)) {
		t.Fatal("expiry", account["expires_at"], err)
	}
	if again := call(admin.Bytes, "POST", "/account-templates/"+id+"/accounts", "https-template-a1", request, 200); again["replayed"] != true || again["account"].(map[string]any)["id"] != accountID {
		t.Fatal("a retried account was not a replay", again)
	}
	refused(call(admin.Bytes, "POST", "/account-templates/"+id+"/accounts", "https-template-a3", map[string]any{"template_revision": 1, "id": secure.NewID(), "label": "Dana Supplier EU", "credential_sha256": secure.Digest([]byte("other " + secure.NewID()))}, 409), "path_exists")
	identity := call(newToken, "GET", "/identity", "", nil, 200)
	home := secure.Digest([]byte("/partners/dana-supplier-eu"))
	if identity["actor_id"] != accountID || identity["root_policy_digest"] != home || strings.Join(toStrings(identity["permissions"]), ",") != "list,read,write" {
		t.Fatal("the new credential's identity", identity)
	}

	update := map[string]any{"operation": "update", "id": id, "expected_revision": 1, "template": map[string]any{"label": "Partner uploader", "namespace_root": "/partners", "home_folders": true, "permissions": []string{"list", "read"}, "lifetime_days": nil}}
	if out = call(admin.Bytes, "POST", "/account-templates", "", update, 200); out["template"].(map[string]any)["revision"] != float64(2) {
		t.Fatal("update", out)
	}
	refused(call(admin.Bytes, "POST", "/account-templates", "", update, 409), "revision_conflict")
	refused(call(admin.Bytes, "POST", "/account-templates/"+id+"/accounts", "https-template-a4", map[string]any{"template_revision": 1, "id": secure.NewID(), "label": "Eve Stale", "credential_sha256": secure.Digest([]byte("stale " + secure.NewID()))}, 409), "revision_conflict")
	if out = call(admin.Bytes, "POST", "/account-templates", "", map[string]any{"operation": "retire", "id": id, "expected_revision": 2}, 200); out["template"].(map[string]any)["state"] != "retired" {
		t.Fatal("retire", out)
	}
	refused(call(admin.Bytes, "POST", "/account-templates/"+id+"/accounts", "https-template-a5", map[string]any{"template_revision": 3, "id": secure.NewID(), "label": "Finn Late", "credential_sha256": secure.Digest([]byte("late " + secure.NewID()))}, 409), "account_template_retired")
	if listed := call(admin.Bytes, "GET", "/account-templates", "", nil, 200)["templates"].([]any); len(listed) != 1 || listed[0].(map[string]any)["state"] != "retired" {
		t.Fatal("list after retire", listed)
	}
	if identity = call(newToken, "GET", "/identity", "", nil, 200); identity["root_policy_digest"] != home || strings.Join(toStrings(identity["permissions"]), ",") != "list,read,write" {
		t.Fatal("retiring the template changed an account it made", identity)
	}
}

func toStrings(v any) []string {
	list, _ := v.([]any)
	out := make([]string, 0, len(list))
	for _, item := range list {
		s, _ := item.(string)
		out = append(out, s)
	}
	return out
}

//go:build integration

package api

import (
	"encoding/json"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
)

// TestSFTPLoginNamesOverHTTPSAreSetOnceByManagers sets and lists SFTP login
// names over real HTTPS on real PostgreSQL: a reader may neither read nor
// set them, a name is set once (the same name again changes nothing), a
// taken name or a second name is refused by name, malformed and
// tenant-shaped names are refused, and the list pages in name order.
func TestSFTPLoginNamesOverHTTPSAreSetOnceByManagers(t *testing.T) {
	service, scope, admin, server := browserAPI(t, time.Minute)
	base := "/v1/tenants/" + scope.Tenant + "/partners/" + scope.Partner + "/sftp-login-aliases"
	account := func(label string, permissions ...string) (string, []byte) {
		t.Helper()
		token := []byte(secure.Digest([]byte("alias " + label + secure.NewID())))
		id := secure.NewID()
		if _, err := service.DB.ChangeAccount(t.Context(), scope, "alias-"+label, store.AccountCommand{Operation: "create", ID: id, CredentialHash: secure.Digest(token),
			Policy: &store.AccountPolicy{Label: label, Root: "/", Permissions: permissions}}); err != nil {
			t.Fatal(err)
		}
		return id, token
	}
	_, reader := account("reader", "read", "list")
	acme, _ := account("acme", "read", "write", "list")
	globex, _ := account("globex", "read", "write", "list")
	call := func(token []byte, method, query, body string, want int) map[string]any {
		t.Helper()
		var raw []byte
		if body != "" {
			raw = []byte(body)
		}
		_, out := exchangeAPIRequest(t, server, method, base+query, nil, map[string]string{"Authorization": "Bearer " + string(token), "Content-Type": "application/json"}, raw, want)
		var decoded map[string]any
		if err := json.Unmarshal(out, &decoded); err != nil {
			t.Fatalf("%s answered %d with non-JSON", method, want)
		}
		return decoded
	}
	set := func(account, alias string) string { return `{"account_id":"` + account + `","alias":"` + alias + `"}` }
	if out := call(reader, "GET", "", "", 403); out["error"] != "permission_denied" {
		t.Fatal(out)
	}
	if out := call(reader, "POST", "", set(acme, "acme"), 403); out["error"] != "permission_denied" {
		t.Fatal(out)
	}
	if out := call(admin.Bytes, "POST", "", set(acme, "acme"), 200); out["alias"] != "acme" {
		t.Fatal("set", out)
	}
	call(admin.Bytes, "POST", "", set(acme, "acme"), 200)
	for name, body := range map[string]string{"another account": set(globex, "acme"), "a second name": set(acme, "acme-2")} {
		if out := call(admin.Bytes, "POST", "", body, 409); out["error"] != "sftp_login_alias_taken" {
			t.Fatal(name, out)
		}
	}
	for name, body := range map[string]string{"a space": set(globex, "bad name"), "tenant-shaped": set(globex, secure.NewID()), "unknown field": `{"account_id":"` + globex + `","alias":"g","x":1}`} {
		if out := call(admin.Bytes, "POST", "", body, 400); out["error"] != "invalid_sftp_login_alias" {
			t.Fatal(name, out)
		}
	}
	call(admin.Bytes, "POST", "", set(globex, "globex@eu"), 200)
	page := call(admin.Bytes, "GET", "?limit=1", "", 200)
	if aliases := page["aliases"].([]any); len(aliases) != 1 || aliases[0].(map[string]any)["alias"] != "acme" || page["next"] != "acme" {
		t.Fatal("first page", page)
	}
	page = call(admin.Bytes, "GET", "?limit=1&after=acme", "", 200)
	if aliases := page["aliases"].([]any); len(aliases) != 1 || aliases[0].(map[string]any)["account_id"] != globex || page["next"] != nil {
		t.Fatal("second page", page)
	}
	if out := call(admin.Bytes, "GET", "?limit=0", "", 400); out["error"] != "invalid_page_limit" {
		t.Fatal(out)
	}
}

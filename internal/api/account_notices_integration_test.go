//go:build integration

package api

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
)

// An account manager sets and clears any account's stop notice address
// over HTTPS, an account its own; another account is refused, and each
// change names the revision it replaces.
func TestAccountNoticeAddressOverHTTPS(t *testing.T) {
	service, scope, credential, server := browserAPI(t, time.Minute)
	ctx := context.Background()
	cookie, csrf := loginBrowser(t, server, scope, credential)
	prefix := "/v1/tenants/" + scope.Tenant + "/partners/" + scope.Partner
	write := map[string]string{"Origin": server.URL, "X-CSRF-Token": csrf, "Content-Type": "application/json"}
	account := func(name string) (string, map[string]string) {
		t.Helper()
		path := filepath.Join(t.TempDir(), name)
		if err := secure.WriteToken(path); err != nil {
			t.Fatal(err)
		}
		token, err := secure.ReadSecret(path, 64)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(token.Close)
		id := secure.NewID()
		if _, err = service.DB.ChangeAccount(ctx, scope, "notice-"+name, store.AccountCommand{Operation: "create", ID: id, CredentialHash: secure.Digest(token.Bytes),
			Policy: &store.AccountPolicy{Label: name, Root: "/", Permissions: []string{"read", "list"}}}); err != nil {
			t.Fatal(err)
		}
		return id, map[string]string{"Authorization": "Bearer " + string(token.Bytes), "Content-Type": "application/json"}
	}
	alice, asAlice := account("alice")
	_, asBob := account("bob")
	path := prefix + "/accounts/" + alice + "/notice-address"

	var notice store.AccountNotice
	if _, raw := browserRequest(t, server, "GET", path, cookie, nil, "", 200); json.Unmarshal(raw, &notice) != nil || notice.Revision != 0 || notice.Address != "" {
		t.Fatal("none yet", string(raw))
	}
	browserRequest(t, server, "POST", path, cookie, map[string]string{"Origin": server.URL, "Content-Type": "application/json"}, `{"address":"alice@partner.example","expected_revision":0}`, 403)
	var result store.AccountNoticeResult
	if _, raw := browserRequest(t, server, "POST", path, cookie, write, `{"address":"alice@partner.example","expected_revision":0}`, 200); json.Unmarshal(raw, &result) != nil ||
		result.Notice.Revision != 1 || result.Replayed {
		t.Fatal("manager set", string(raw))
	}
	if _, raw := browserRequest(t, server, "POST", path, cookie, write, `{"address":"alice@partner.example","expected_revision":0}`, 200); json.Unmarshal(raw, &result) != nil || !result.Replayed {
		t.Fatal("repeat", string(raw))
	}
	// Alice reads and changes her own; Bob is refused either way.
	if _, raw := browserRequest(t, server, "GET", path, nil, asAlice, "", 200); json.Unmarshal(raw, &notice) != nil || notice.Address != "alice@partner.example" {
		t.Fatal("own read", string(raw))
	}
	browserRequest(t, server, "POST", path, nil, asAlice, `{"address":"a.smith@partner.example","expected_revision":0}`, 409)
	browserRequest(t, server, "POST", path, nil, asAlice, `{"address":"a.smith@partner.example","expected_revision":1}`, 200)
	browserRequest(t, server, "GET", path, nil, asBob, "", 403)
	browserRequest(t, server, "POST", path, nil, asBob, `{"address":"bob@partner.example","expected_revision":2}`, 403)
	for _, body := range []string{`{"address":"not an address","expected_revision":2}`, `{"address":"a@partner.example","expected_revision":2,"account_id":"x"}`, `{"address":"","expected_revision":0}`} {
		if _, raw := browserRequest(t, server, "POST", path, cookie, write, body, 400); !strings.Contains(string(raw), "invalid_account_notice") {
			t.Fatal(body, string(raw))
		}
	}
	browserRequest(t, server, "GET", prefix+"/accounts/"+secure.NewID()+"/notice-address", cookie, nil, "", 404)
	// Clearing keeps the revision and removes the address.
	// The partner's notice settings: an account manager turns notices on
	// and off; an ordinary account is refused; a relay with a fixed
	// recipient is not a notice relay.
	settings := prefix + "/account-notice-settings"
	var current store.AccountNoticeSettings
	if _, raw := browserRequest(t, server, "GET", settings, cookie, nil, "", 200); json.Unmarshal(raw, &current) != nil || current.Revision != 0 || current.LeadDays != nil {
		t.Fatal("settings before", string(raw))
	}
	relay := `{"address":"127.0.0.1:2525","server_name":"relay.corp.example","ca_reference":"/etc/freightctl/relay-ca.pem","ca_sha256":"` + strings.Repeat("c", 64) +
		`","starttls":false,"user":"","password_reference":"","password_sha256":"","from":"freightctl@corp.example","to":""}`
	on := `{"lead_days":7,"expected_revision":0,"mail":` + relay + `}`
	browserRequest(t, server, "GET", settings, nil, asBob, "", 403)
	browserRequest(t, server, "POST", settings, nil, asBob, on, 403)
	if _, raw := browserRequest(t, server, "POST", settings, cookie, write, strings.Replace(on, `"to":""`, `"to":"x@partner.example"`, 1), 400); !strings.Contains(string(raw), "invalid_account_notice") {
		t.Fatal("a relay with a fixed recipient", string(raw))
	}
	var turned store.AccountNoticeSettingsResult
	if _, raw := browserRequest(t, server, "POST", settings, cookie, write, on, 200); json.Unmarshal(raw, &turned) != nil || turned.Settings.Revision != 1 ||
		turned.Settings.LeadDays == nil || *turned.Settings.LeadDays != 7 || turned.Settings.Mail == nil || turned.Settings.Mail.From != "freightctl@corp.example" {
		t.Fatal("turn on", string(raw))
	}
	if _, raw := browserRequest(t, server, "POST", settings, cookie, write, on, 200); !strings.Contains(string(raw), `"replayed":true`) {
		t.Fatal("repeat", string(raw))
	}
	var off store.AccountNoticeSettingsResult
	if _, raw := browserRequest(t, server, "POST", settings, cookie, write, `{"lead_days":null,"mail":null,"expected_revision":1}`, 200); json.Unmarshal(raw, &off) != nil ||
		off.Settings.Revision != 2 || off.Settings.LeadDays != nil {
		t.Fatal("turn off", string(raw))
	}

	// What became of each notice: account managers only, a page at a time.
	notices := prefix + "/account-stop-notices"
	if _, raw := browserRequest(t, server, "GET", notices, cookie, nil, "", 200); string(raw) != `{"notices":[]}`+"\n" && string(raw) != `{"notices":[]}` {
		t.Fatal("no notices yet", string(raw))
	}
	browserRequest(t, server, "GET", notices, nil, asBob, "", 403)
	for _, bad := range []string{"?limit=0", "?limit=101", "?limit=x", "?after=" + secure.NewID(), "?after=x"} {
		if _, raw := browserRequest(t, server, "GET", notices+bad, cookie, nil, "", 400); !strings.Contains(string(raw), "invalid_account_notice") {
			t.Fatal("a bad notice page", bad, string(raw))
		}
	}

	var cleared store.AccountNoticeResult
	if _, raw := browserRequest(t, server, "POST", path, cookie, write, `{"address":"","expected_revision":2}`, 200); json.Unmarshal(raw, &cleared) != nil ||
		cleared.Notice.Revision != 3 || cleared.Notice.Address != "" {
		t.Fatal("clear", string(raw))
	}
}

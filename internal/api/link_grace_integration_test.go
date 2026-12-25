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

// TestLinkGraceOverHTTPS sets the partner's link rule through the real HTTPS
// API on real PostgreSQL: any account reads it, only a manager with the
// session's CSRF token changes it, from the revision it was shown, and a
// malformed change is refused by name.
func TestLinkGraceOverHTTPS(t *testing.T) {
	service, scope, credential, server := browserAPI(t, time.Minute)
	cookie, csrf := loginBrowser(t, server, scope, credential)
	path := "/v1/tenants/" + scope.Tenant + "/partners/" + scope.Partner + "/link-grace"
	write := map[string]string{"Origin": server.URL, "X-CSRF-Token": csrf, "Content-Type": "application/json"}
	file := filepath.Join(t.TempDir(), "reader")
	if err := secure.WriteToken(file); err != nil {
		t.Fatal(err)
	}
	token, err := secure.ReadSecret(file, 64)
	if err != nil {
		t.Fatal(err)
	}
	defer token.Close()
	if _, err = service.DB.ChangeAccount(context.Background(), scope, "link-grace-reader", store.AccountCommand{Operation: "create", ID: secure.NewID(), CredentialHash: secure.Digest(token.Bytes),
		Policy: &store.AccountPolicy{Label: "Reader", Root: "/", Permissions: []string{"read", "list"}}}); err != nil {
		t.Fatal(err)
	}
	reader := map[string]string{"Authorization": "Bearer " + string(token.Bytes), "Content-Type": "application/json"}

	var rule store.LinkGrace
	response, raw := browserRequest(t, server, "GET", path, nil, reader, "", 200)
	if json.Unmarshal(raw, &rule) != nil || rule.Revision != 0 || rule.GraceDays != nil || response.Header.Get("Cache-Control") != "no-store" {
		t.Fatal("initial rule", string(raw))
	}
	browserRequest(t, server, "GET", path, nil, nil, "", 401)
	browserRequest(t, server, "PUT", path, nil, reader, `{"grace_days":7,"expected_revision":0}`, 403)
	browserRequest(t, server, "PUT", path, cookie, map[string]string{"Origin": server.URL, "Content-Type": "application/json"}, `{"grace_days":7,"expected_revision":0}`, 403)
	for _, bad := range []string{`{"grace_days":0,"expected_revision":0}`, `{"grace_days":91,"expected_revision":0}`, `{"grace_days":"7","expected_revision":0}`, `{"grace_days":7}`, `{"expected_revision":0}`,
		`{"grace_days":7,"expected_revision":0,"extra":1}`, `{"grace_days":7,"expected_revision":-1}`, ``, `{"grace_days":7,"expected_revision":0,"pad":"` + strings.Repeat("x", 2000) + `"}`} {
		if _, body := browserRequest(t, server, "PUT", path, cookie, write, bad, 400); !strings.Contains(string(body), "invalid_link_grace") {
			t.Fatal("malformed rule", bad, string(body))
		}
	}
	browserRequest(t, server, "PUT", path, cookie, write, `{"grace_days":7,"expected_revision":3}`, 409)
	var set store.LinkGraceResult
	for i, replayed := range []bool{false, true} {
		_, raw = browserRequest(t, server, "PUT", path, cookie, write, `{"grace_days":7,"expected_revision":0}`, 200)
		if json.Unmarshal(raw, &set) != nil || set.Rule.Revision != 1 || set.Rule.GraceDays == nil || *set.Rule.GraceDays != 7 || set.Replayed != replayed {
			t.Fatal("set", i, string(raw))
		}
	}
	_, raw = browserRequest(t, server, "PUT", path, cookie, write, `{"grace_days":null,"expected_revision":1}`, 200)
	if json.Unmarshal(raw, &set) != nil || set.Rule.Revision != 2 || set.Rule.GraceDays != nil {
		t.Fatal("turn off", string(raw))
	}
}

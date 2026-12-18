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

// TestAttentionDigestsOverHTTPS lists and revokes attention digests through
// the real HTTPS API on real PostgreSQL: an account sees only its own,
// revoking needs CSRF from a browser, an empty body and an existing digest
// of the caller, another account gets 404, and revoking twice is harmless.
func TestAttentionDigestsOverHTTPS(t *testing.T) {
	service, scope, credential, server := browserAPI(t, time.Minute)
	ctx := context.Background()
	cookie, csrf := loginBrowser(t, server, scope, credential)
	prefix := "/v1/tenants/" + scope.Tenant + "/partners/" + scope.Partner
	write := map[string]string{"Origin": server.URL, "X-CSRF-Token": csrf, "Content-Type": "application/json"}
	mail := &store.NotificationMail{Address: "127.0.0.1:2525", ServerName: "relay.freightctl.test", CAReference: "/etc/freightctl/relay-ca.pem", CASHA256: strings.Repeat("c", 64),
		From: "freightctl@corp.example", To: "ops@partner.example"}
	d, err := service.DB.CreateAttentionDigest(ctx, scope, store.AttentionDigestInput{ID: secure.NewID(), Mail: mail, HorizonSeconds: 86400, EverySeconds: 14400})
	if err != nil {
		t.Fatal(err)
	}
	tokenPath := filepath.Join(t.TempDir(), "other")
	if err = secure.WriteToken(tokenPath); err != nil {
		t.Fatal(err)
	}
	token, err := secure.ReadSecret(tokenPath, 64)
	if err != nil {
		t.Fatal(err)
	}
	defer token.Close()
	if _, err = service.DB.ChangeAccount(ctx, scope, "digest-other", store.AccountCommand{Operation: "create", ID: secure.NewID(), CredentialHash: secure.Digest(token.Bytes),
		Policy: &store.AccountPolicy{Label: "Other", Root: "/", Permissions: []string{"read", "list"}}}); err != nil {
		t.Fatal(err)
	}
	other := map[string]string{"Authorization": "Bearer " + string(token.Bytes), "Content-Type": "application/json"}

	var list struct {
		Digests []store.AttentionDigest `json:"digests"`
	}
	_, raw := browserRequest(t, server, "GET", prefix+"/attention-digests", cookie, nil, "", 200)
	if json.Unmarshal(raw, &list) != nil || len(list.Digests) != 1 || list.Digests[0].ID != d.ID || list.Digests[0].To != "ops@partner.example" || list.Digests[0].State != "active" {
		t.Fatal("own list", string(raw))
	}
	_, raw = browserRequest(t, server, "GET", prefix+"/attention-digests", nil, other, "", 200)
	if json.Unmarshal(raw, &list) != nil || len(list.Digests) != 0 {
		t.Fatal("another account saw the digest", string(raw))
	}
	revoke := prefix + "/attention-digests/" + d.ID + "/revoke"
	browserRequest(t, server, "POST", revoke, cookie, map[string]string{"Origin": server.URL, "Content-Type": "application/json"}, `{}`, 403)
	if _, body := browserRequest(t, server, "POST", revoke, cookie, write, `{"digest_id":"x"}`, 400); !strings.Contains(string(body), "invalid_attention_digest") {
		t.Fatal("a non-empty body", string(body))
	}
	browserRequest(t, server, "POST", prefix+"/attention-digests/"+secure.NewID()+"/revoke", cookie, write, `{}`, 404)
	browserRequest(t, server, "POST", revoke, nil, other, `{}`, 404)
	if _, body := browserRequest(t, server, "POST", revoke, cookie, write, `{}`, 200); !strings.Contains(string(body), `"state":"revoked"`) {
		t.Fatal("revoke", string(body))
	}
	browserRequest(t, server, "POST", revoke, cookie, write, `{}`, 200)
	_, raw = browserRequest(t, server, "GET", prefix+"/attention-digests", cookie, nil, "", 200)
	if json.Unmarshal(raw, &list) != nil || len(list.Digests) != 1 || list.Digests[0].State != "revoked" {
		t.Fatal("after revoke", string(raw))
	}

	// Making one over HTTPS takes the CLI's request. Only an administrator
	// or connections manager may name a relay; the caller picks digest_id,
	// so a retry answers the same digest and another definition under that
	// ID is refused.
	create := prefix + "/attention-digests"
	input := store.AttentionDigestInput{ID: secure.NewID(), Mail: mail, HorizonSeconds: 43200, EverySeconds: 3600, Sections: []string{"partner_certificate_expiry", "held_files"}}
	body, err := json.Marshal(input)
	if err != nil {
		t.Fatal(err)
	}
	browserRequest(t, server, "POST", create, nil, other, string(body), 403)
	browserRequest(t, server, "POST", create, cookie, map[string]string{"Origin": server.URL, "Content-Type": "application/json"}, string(body), 403)
	for name, bad := range map[string]string{
		"no digest_id":    strings.Replace(string(body), `"digest_id":"`+input.ID+`",`, "", 1),
		"unknown field":   strings.Replace(string(body), `"horizon_seconds"`, `"owner":"x","horizon_seconds"`, 1),
		"unknown section": strings.Replace(string(body), `"held_files"`, `"everything"`, 1),
	} {
		if bad == string(body) {
			t.Fatal(name, "did not change the request")
		}
		if _, refused := browserRequest(t, server, "POST", create, cookie, write, bad, 400); !strings.Contains(string(refused), "invalid_attention_digest") {
			t.Fatal(name, string(refused))
		}
	}
	var made, again store.AttentionDigest
	if _, raw = browserRequest(t, server, "POST", create, cookie, write, string(body), 200); json.Unmarshal(raw, &made) != nil || made.ID != input.ID ||
		made.State != "active" || made.To != mail.To || made.HorizonSeconds != 43200 || made.EverySeconds != 3600 || strings.Join(made.Sections, ",") != "held_files,partner_certificate_expiry" {
		t.Fatal("create", string(raw))
	}
	if _, raw = browserRequest(t, server, "POST", create, cookie, write, string(body), 200); json.Unmarshal(raw, &again) != nil || again.ID != made.ID || again.MailSHA256 != made.MailSHA256 {
		t.Fatal("a repeated create made another digest", string(raw))
	}
	changed := strings.Replace(string(body), `"every_seconds":3600`, `"every_seconds":7200`, 1)
	if changed == string(body) {
		t.Fatal("the changed definition is the same")
	}
	browserRequest(t, server, "POST", create, cookie, write, changed, 409)
	_, raw = browserRequest(t, server, "GET", prefix+"/attention-digests", cookie, nil, "", 200)
	if json.Unmarshal(raw, &list) != nil || len(list.Digests) != 2 {
		t.Fatal("after create", string(raw))
	}
}

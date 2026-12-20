//go:build integration

package api

import (
	"context"
	"encoding/base32"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/audit"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/crypto/webauthntest"
	"github.com/ctlplne/freightctl/internal/store"
)

// TestPasskeysOverHTTPS drives passkeys through the real HTTPS API on real
// PostgreSQL with a software security key: added only from a browser
// session that passed two-step sign-in, used once instead of a code, never
// with a code, refused when replayed, and removed. A server without
// --passkey-origin offers none.
func TestPasskeysOverHTTPS(t *testing.T) {
	service, scope, admin, _ := browserAPI(t, time.Minute)
	ctx := context.Background()
	keyPath := filepath.Join(t.TempDir(), "mfa-key")
	if err := secure.WriteToken(keyPath); err != nil {
		t.Fatal(err)
	}
	key, err := secure.LoadMFAKey(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(key.Close)
	rp, err := store.NewPasskeyOrigin("https://files.example.test")
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewTLSServer(NewWithOptions(service, &audit.Service{DB: service.DB}, Options{BrowserSessionLifetime: time.Minute, MFAKey: key, PasskeyOrigin: rp}))
	t.Cleanup(server.Close)
	server.Client().Timeout = 10 * time.Second
	plain := httptest.NewTLSServer(NewWithOptions(service, &audit.Service{DB: service.DB}, Options{BrowserSessionLifetime: time.Minute, MFAKey: key}))
	t.Cleanup(plain.Close)
	plain.Client().Timeout = 10 * time.Second

	personPath := filepath.Join(t.TempDir(), "person")
	if err = secure.WriteToken(personPath); err != nil {
		t.Fatal(err)
	}
	person, err := secure.ReadSecret(personPath, 64)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(person.Close)
	personID := secure.NewID()
	if _, err = service.DB.ChangeAccount(ctx, scope, "create-person", store.AccountCommand{Operation: "create", ID: personID, CredentialHash: secure.Digest(person.Bytes),
		Policy: &store.AccountPolicy{Label: "passkey person", Root: "/", Permissions: []string{"read", "list"}}}); err != nil {
		t.Fatal(err)
	}
	personScope := store.Scope{Tenant: scope.Tenant, Partner: scope.Partner, TokenHash: secure.Digest(person.Bytes)}
	base := "/v1/tenants/" + scope.Tenant + "/partners/" + scope.Partner

	for _, c := range []struct {
		s    *httptest.Server
		want bool
	}{{server, true}, {plain, false}} {
		_, raw := browserRequest(t, c.s, "GET", "/v1/sign-in/methods", nil, nil, "", 200)
		var methods SignInMethods
		if json.Unmarshal(raw, &methods) != nil || methods.Passkeys != c.want {
			t.Fatalf("sign-in methods %s, want passkeys %v", raw, c.want)
		}
	}

	// Two-step sign-in on, then a session that passed it.
	e, err := service.DB.BeginMFAEnrollment(ctx, personScope, "enroll", key, "freightctl")
	if err != nil {
		t.Fatal(err)
	}
	seed, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(e.Secret)
	if err != nil {
		t.Fatal(err)
	}
	for time.Now().Unix()%secure.TOTPPeriod > secure.TOTPPeriod-8 {
		time.Sleep(250 * time.Millisecond)
	}
	step := secure.TOTPStep(time.Now())
	if _, err = service.DB.ConfirmMFAEnrollment(ctx, personScope, "confirm", secure.TOTPCodeForTest(seed, step-1), key); err != nil {
		t.Fatal(err)
	}
	signIn := func(s *httptest.Server, extra map[string]string, expected int) (*http.Cookie, string, []byte) {
		t.Helper()
		h := map[string]string{"Authorization": "Bearer " + string(person.Bytes), "Idempotency-Key": secure.NewID(), "Origin": s.URL}
		for k, v := range extra {
			h[k] = v
		}
		response, body := browserRequest(t, s, "POST", base+"/browser-session", nil, h, "", expected)
		if expected != 200 {
			return nil, "", body
		}
		var v struct {
			CSRF string `json:"csrf_token"`
		}
		if json.Unmarshal(body, &v) != nil || len(response.Cookies()) != 1 {
			t.Fatal("sign-in response")
		}
		return response.Cookies()[0], v.CSRF, body
	}
	refusal := func(body []byte, code string) {
		t.Helper()
		if string(body) != `{"error":"`+code+`"}`+"\n" {
			t.Fatalf("refusal %s, want %s", body, code)
		}
	}
	cookie, csrf, _ := signIn(server, map[string]string{"X-Freightctl-MFA-Code": secure.TOTPCodeForTest(seed, step)}, 200)
	// A signed-in page may still ask which ways in exist.
	if _, raw := browserRequest(t, server, "GET", "/v1/sign-in/methods", cookie, map[string]string{"Origin": server.URL}, "", 200); !strings.Contains(string(raw), `"passkeys":true`) {
		t.Fatalf("sign-in methods with a session cookie: %s", raw)
	}
	inSession := func(s *httptest.Server, c *http.Cookie, token, idempotency string) map[string]string {
		h := map[string]string{"Origin": s.URL, "X-CSRF-Token": token}
		if idempotency != "" {
			h["Idempotency-Key"] = idempotency
		}
		return h
	}

	// Adding: never with the credential alone, never without an origin.
	_, raw := browserRequest(t, server, "POST", base+"/mfa/passkeys/registration", nil, map[string]string{"Authorization": "Bearer " + string(person.Bytes)}, "", 403)
	refusal(raw, "passkey_session_required")
	plainCookie, plainCSRF, _ := signIn(plain, map[string]string{"X-Freightctl-MFA-Code": secure.TOTPCodeForTest(seed, step+1)}, 200)
	_, raw = browserRequest(t, plain, "POST", base+"/mfa/passkeys/registration", plainCookie, inSession(plain, plainCookie, plainCSRF, ""), "", 503)
	refusal(raw, "passkeys_unavailable")
	_, raw = browserRequest(t, server, "POST", base+"/mfa/passkeys/registration", cookie, inSession(server, cookie, csrf, ""), "", 200)
	var ceremony store.PasskeyCeremony
	if json.Unmarshal(raw, &ceremony) != nil || ceremony.RPID != rp.RPID || ceremony.UserName != personID || len(ceremony.CredentialIDs) != 0 {
		t.Fatalf("registration options %s", raw)
	}
	challenge, err := base64.RawURLEncoding.DecodeString(ceremony.Challenge)
	if err != nil {
		t.Fatal(err)
	}
	desk, err := webauthntest.New(rp.Origin, rp.RPID)
	if err != nil {
		t.Fatal(err)
	}
	att, cd := desk.Register(challenge)
	answer, _ := json.Marshal(passkeyRegistrationRequest{Label: "Desk key", ClientDataJSON: base64.RawURLEncoding.EncodeToString(cd), AttestationObject: base64.RawURLEncoding.EncodeToString(att)})
	h := inSession(server, cookie, csrf, "add-desk")
	h["Content-Type"] = "application/json"
	_, raw = browserRequest(t, server, "POST", base+"/mfa/passkeys", cookie, h, string(answer), 200)
	var added store.PasskeyResult
	if json.Unmarshal(raw, &added) != nil || added.Passkey.Label != "Desk key" || added.Passkey.State != "active" || added.Replayed {
		t.Fatalf("added %s", raw)
	}
	_, raw = browserRequest(t, server, "GET", base+"/mfa/passkeys", cookie, map[string]string{"Origin": server.URL}, "", 200)
	var list passkeyList
	if json.Unmarshal(raw, &list) != nil || len(list.Passkeys) != 1 || list.Passkeys[0].ID != added.Passkey.ID {
		t.Fatalf("list %s", raw)
	}

	// A second key, lost later: a root account manager removes just that one.
	_, raw = browserRequest(t, server, "POST", base+"/mfa/passkeys/registration", cookie, inSession(server, cookie, csrf, ""), "", 200)
	if json.Unmarshal(raw, &ceremony) != nil {
		t.Fatalf("registration options %s", raw)
	}
	if challenge, err = base64.RawURLEncoding.DecodeString(ceremony.Challenge); err != nil {
		t.Fatal(err)
	}
	travel, err := webauthntest.New(rp.Origin, rp.RPID)
	if err != nil {
		t.Fatal(err)
	}
	att, cd = travel.Register(challenge)
	answer, _ = json.Marshal(passkeyRegistrationRequest{Label: "Travel key", ClientDataJSON: base64.RawURLEncoding.EncodeToString(cd), AttestationObject: base64.RawURLEncoding.EncodeToString(att)})
	h = inSession(server, cookie, csrf, "add-travel")
	h["Content-Type"] = "application/json"
	_, raw = browserRequest(t, server, "POST", base+"/mfa/passkeys", cookie, h, string(answer), 200)
	var second store.PasskeyResult
	if json.Unmarshal(raw, &second) != nil || second.Passkey.Label != "Travel key" {
		t.Fatalf("second key %s", raw)
	}
	accountKeys := base + "/accounts/" + personID + "/mfa/passkeys"
	_, raw = browserRequest(t, server, "GET", accountKeys, nil, map[string]string{"Authorization": "Bearer " + string(person.Bytes)}, "", 403)
	refusal(raw, "permission_denied")
	_, raw = browserRequest(t, server, "GET", accountKeys, nil, map[string]string{"Authorization": "Bearer " + string(admin.Bytes)}, "", 200)
	if json.Unmarshal(raw, &list) != nil || len(list.Passkeys) != 2 || list.Passkeys[1].ID != second.Passkey.ID {
		t.Fatalf("a manager's list %s", raw)
	}
	_, raw = browserRequest(t, server, "DELETE", accountKeys+"/"+second.Passkey.ID, nil, map[string]string{"Authorization": "Bearer " + string(person.Bytes), "Idempotency-Key": "person-via-manager"}, "", 403)
	refusal(raw, "permission_denied")
	_, raw = browserRequest(t, server, "DELETE", accountKeys+"/"+second.Passkey.ID, nil, map[string]string{"Authorization": "Bearer " + string(admin.Bytes), "Idempotency-Key": "manager-remove-travel"}, "", 200)
	var gone store.PasskeyResult
	if json.Unmarshal(raw, &gone) != nil || gone.Passkey.State != "removed" || gone.Passkey.ID != second.Passkey.ID {
		t.Fatalf("a manager's removal %s", raw)
	}
	_, raw = browserRequest(t, server, "GET", base+"/mfa/passkeys", cookie, map[string]string{"Origin": server.URL}, "", 200)
	if json.Unmarshal(raw, &list) != nil || len(list.Passkeys) != 1 || list.Passkeys[0].ID != added.Passkey.ID {
		t.Fatalf("the other key must stay: %s", raw)
	}

	// Signing in with it instead of a code.
	begin := func() []byte {
		t.Helper()
		_, raw := browserRequest(t, server, "POST", base+"/mfa/passkeys/sign-in", nil, map[string]string{"Authorization": "Bearer " + string(person.Bytes)}, "", 200)
		var c store.PasskeyCeremony
		if json.Unmarshal(raw, &c) != nil || len(c.CredentialIDs) != 1 || c.CredentialIDs[0] != base64.RawURLEncoding.EncodeToString(desk.ID) || c.UserID != "" {
			t.Fatalf("sign-in options %s", raw)
		}
		b, err := base64.RawURLEncoding.DecodeString(c.Challenge)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	header := func(challenge []byte) string {
		ad, cd, sig := desk.Assert(challenge, rp.Origin, rp.RPID)
		enc := base64.RawURLEncoding.EncodeToString
		return enc(desk.ID) + "." + enc(ad) + "." + enc(cd) + "." + enc(sig)
	}
	signed := header(begin())
	_, _, raw = signIn(server, map[string]string{"X-Freightctl-MFA-Passkey": signed, "X-Freightctl-MFA-Code": secure.TOTPCodeForTest(seed, step+1)}, 400)
	refusal(raw, "invalid_browser_session_request")
	parts := strings.Split(signed, ".")
	_, _, raw = signIn(server, map[string]string{"X-Freightctl-MFA-Passkey": strings.Join(parts[:3], ".")}, 400)
	refusal(raw, "invalid_browser_session_request")
	viaKey, viaCSRF, _ := signIn(server, map[string]string{"X-Freightctl-MFA-Passkey": signed}, 200)
	browserRequest(t, server, "GET", "/v1/browser/session", viaKey, map[string]string{"Origin": server.URL}, "", 200)
	_, _, raw = signIn(server, map[string]string{"X-Freightctl-MFA-Passkey": signed}, 401)
	refusal(raw, "passkey_rejected")
	// Two passkey headers are refused outright.
	r, err := http.NewRequest("POST", server.URL+base+"/browser-session", nil)
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("Authorization", "Bearer "+string(person.Bytes))
	r.Header.Set("Idempotency-Key", secure.NewID())
	r.Header.Set("Origin", server.URL)
	r.Header.Add("X-Freightctl-MFA-Passkey", header(begin()))
	r.Header.Add("X-Freightctl-MFA-Passkey", signed)
	response, err := server.Client().Do(r)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != 400 {
		t.Fatalf("two passkey headers answered %d", response.StatusCode)
	}

	// Removing it, from a session; then nothing to sign in with.
	_, raw = browserRequest(t, server, "DELETE", base+"/mfa/passkeys/"+added.Passkey.ID, viaKey, inSession(server, viaKey, viaCSRF, "remove-desk"), "", 200)
	var removed store.PasskeyResult
	if json.Unmarshal(raw, &removed) != nil || removed.Passkey.State != "removed" {
		t.Fatalf("removed %s", raw)
	}
	_, raw = browserRequest(t, server, "POST", base+"/mfa/passkeys/sign-in", nil, map[string]string{"Authorization": "Bearer " + string(person.Bytes)}, "", 404)
	refusal(raw, "passkey_not_found")
	t.Logf("passkeys over HTTPS: offered only with an origin, added from a session that passed the code, one lost key removed by a manager, used once instead of a code, refused with a code, malformed, twice and replayed, removed")
}

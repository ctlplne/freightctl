//go:build integration

package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/audit"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
)

// independentAuthenticator plays the person's phone: CPython's standard
// library parses the otpauth:// link the server returned (what a QR scan
// carries) and computes the RFC 6238 code for the current step plus offset.
// None of freightctl's Go code is involved in producing the code.
const independentAuthenticator = `
import base64, hashlib, hmac, struct, sys, time, urllib.parse
u = urllib.parse.urlparse(sys.argv[1])
q = urllib.parse.parse_qs(u.query)
assert u.scheme == "otpauth" and u.netloc == "totp" and q["algorithm"] == ["SHA1"] and q["digits"] == ["6"] and q["period"] == ["30"], u
s = q["secret"][0]
key = base64.b32decode(s + "=" * (-len(s) % 8))
step = int(time.time()) // 30 + int(sys.argv[2])
h = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()
o = h[-1] & 15
print("%06d" % ((struct.unpack(">I", h[o:o + 4])[0] & 0x7fffffff) % 1000000))
`

func authenticatorCode(t *testing.T, uri string, offset int) string {
	t.Helper()
	out, err := exec.Command("python3", "-I", "-c", independentAuthenticator, uri, strconv.Itoa(offset)).Output()
	code := strings.TrimSpace(string(out))
	if err != nil || len(code) != 6 {
		t.Fatalf("independent authenticator failed: %v", err)
	}
	return code
}

func TestMFAOverHTTPSWithAnIndependentAuthenticator(t *testing.T) {
	service, scope, admin, _ := browserAPI(t, time.Minute)
	keyPath := filepath.Join(t.TempDir(), "mfa-key")
	if err := secure.WriteToken(keyPath); err != nil {
		t.Fatal(err)
	}
	key, err := secure.LoadMFAKey(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(key.Close)
	server := httptest.NewTLSServer(NewWithOptions(service, &audit.Service{DB: service.DB}, Options{BrowserSessionLifetime: time.Minute, MFAKey: key}))
	t.Cleanup(server.Close)
	server.Client().Timeout = 10 * time.Second
	keyless := httptest.NewTLSServer(NewWithOptions(service, &audit.Service{DB: service.DB}, Options{BrowserSessionLifetime: time.Minute}))
	t.Cleanup(keyless.Close)
	keyless.Client().Timeout = 10 * time.Second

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
	if _, err = service.DB.ChangeAccount(context.Background(), scope, "create-person", store.AccountCommand{Operation: "create", ID: personID, CredentialHash: secure.Digest(person.Bytes),
		Policy: &store.AccountPolicy{Label: "ops person", Root: "/", Permissions: []string{"read", "list"}}}); err != nil {
		t.Fatal(err)
	}
	base := "/v1/tenants/" + scope.Tenant + "/partners/" + scope.Partner
	bearer := func(secret *secure.Secret, key string) map[string]string {
		h := map[string]string{"Authorization": "Bearer " + string(secret.Bytes)}
		if key != "" {
			h["Idempotency-Key"] = key
		}
		return h
	}
	signIn := func(s *httptest.Server, code string, expected int) (*http.Cookie, string, []byte) {
		t.Helper()
		h := bearer(person, secure.NewID())
		h["Origin"] = s.URL
		if code != "" {
			h["X-Freightctl-MFA-Code"] = code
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
	cookieAlive := func(c *http.Cookie, expected int) {
		t.Helper()
		browserRequest(t, server, "GET", "/v1/browser/session", c, map[string]string{"Origin": server.URL}, "", expected)
	}

	_, raw := exchangeAPIRequest(t, server, "GET", base+"/mfa", nil, bearer(person, ""), nil, 200)
	var status store.MFAStatus
	if json.Unmarshal(raw, &status) != nil || status.State != "none" || status.AccountID != personID {
		t.Fatalf("initial status: %s", raw)
	}
	// Enroll from a browser session opened with the credential alone.
	cookie, csrf, _ := signIn(server, "", 200)
	if _, raw = exchangeAPIRequest(t, keyless, "POST", base+"/mfa/enrollment", cookie, map[string]string{"Origin": keyless.URL, "X-CSRF-Token": csrf, "Idempotency-Key": "enroll-keyless"}, nil, 503); string(raw) != `{"error":"mfa_unavailable"}`+"\n" {
		t.Fatalf("keyless enrollment: %s", raw)
	}
	response, raw := exchangeAPIRequest(t, server, "POST", base+"/mfa/enrollment", cookie, map[string]string{"Origin": server.URL, "X-CSRF-Token": csrf, "Idempotency-Key": "enroll-1"}, nil, 200)
	var enrollment store.MFAEnrollment
	if json.Unmarshal(raw, &enrollment) != nil || enrollment.Status.State != "pending" || len(enrollment.RecoveryCodes) != 10 || response.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("enrollment: %s", raw)
	}
	if !strings.HasPrefix(enrollment.URI, "otpauth://totp/freightctl:ops%20person?") {
		t.Fatalf("provisioning link: %s", enrollment.URI)
	}
	// Stay clear of a 30-second boundary so "the same code again" really is
	// the same step.
	for time.Now().Unix()%secure.TOTPPeriod > secure.TOTPPeriod-10 {
		time.Sleep(250 * time.Millisecond)
	}
	exchangeAPIRequest(t, server, "POST", base+"/mfa/confirmation", nil, bearer(person, "confirm-bad"), []byte(`{"code":"12345","extra":1}`), 400)
	if _, raw = exchangeAPIRequest(t, server, "POST", base+"/mfa/confirmation", nil, bearer(person, "confirm-wrong"), []byte(`{"code":"`+authenticatorCode(t, enrollment.URI, -5)+`"}`), 422); string(raw) != `{"error":"mfa_code_rejected"}`+"\n" {
		t.Fatalf("wrong confirmation: %s", raw)
	}
	_, raw = exchangeAPIRequest(t, server, "POST", base+"/mfa/confirmation", cookie, map[string]string{"Origin": server.URL, "X-CSRF-Token": csrf, "Idempotency-Key": "confirm-1"}, []byte(`{"code":"`+authenticatorCode(t, enrollment.URI, -1)+`"}`), 200)
	var confirmed store.MFAResult
	if json.Unmarshal(raw, &confirmed) != nil || confirmed.Status.State != "active" || confirmed.RevokedSessions != 1 {
		t.Fatalf("confirmation: %s", raw)
	}
	// The session used to enroll was opened without a code, so it is gone.
	cookieAlive(cookie, 401)

	if _, _, raw = signIn(server, "", 401); string(raw) != `{"error":"mfa_required"}`+"\n" {
		t.Fatalf("sign-in without code: %s", raw)
	}
	if _, _, raw = signIn(keyless, authenticatorCode(t, enrollment.URI, 0), 503); string(raw) != `{"error":"mfa_unavailable"}`+"\n" {
		t.Fatalf("keyless server must fail closed: %s", raw)
	}
	verified, _, _ := signIn(server, authenticatorCode(t, enrollment.URI, 0), 200)
	cookieAlive(verified, 200)
	if _, _, raw = signIn(server, authenticatorCode(t, enrollment.URI, 0), 401); string(raw) != `{"error":"mfa_code_rejected"}`+"\n" {
		t.Fatalf("code replay: %s", raw)
	}
	recovered, _, _ := signIn(server, strings.ToLower(enrollment.RecoveryCodes[0]), 200)
	cookieAlive(recovered, 200)
	signIn(server, enrollment.RecoveryCodes[0], 401)

	// Administrator view and reset; an ordinary account gets neither.
	adminIdentity, err := service.DB.Identity(context.Background(), scope)
	if err != nil {
		t.Fatal(err)
	}
	exchangeAPIRequest(t, server, "GET", base+"/accounts/"+adminIdentity.Actor+"/mfa", nil, bearer(person, ""), nil, 403)
	exchangeAPIRequest(t, server, "POST", base+"/accounts/"+adminIdentity.Actor+"/mfa/reset", nil, bearer(person, "reset-admin"), nil, 403)
	exchangeAPIRequest(t, server, "POST", base+"/accounts/"+adminIdentity.Actor+"/mfa/reset", nil, bearer(admin, "reset-self"), nil, 403)
	_, raw = exchangeAPIRequest(t, server, "GET", base+"/accounts/"+personID+"/mfa", nil, bearer(admin, ""), nil, 200)
	if json.Unmarshal(raw, &status) != nil || status.State != "active" || status.RecoveryCodesRemaining != 9 || status.Failures != 1 {
		t.Fatalf("administrator view: %s", raw)
	}
	_, raw = exchangeAPIRequest(t, server, "POST", base+"/accounts/"+personID+"/mfa/reset", nil, bearer(admin, "reset-person"), nil, 200)
	var reset store.MFAResult
	if json.Unmarshal(raw, &reset) != nil || reset.Status.State != "disabled" || reset.Status.LastOperation != "reset" {
		t.Fatalf("reset: %s", raw)
	}
	exchangeAPIRequest(t, server, "POST", base+"/accounts/"+personID+"/mfa/reset", nil, bearer(admin, "reset-person-again"), nil, 409)
	signIn(server, "", 200)
	if strings.Contains(string(raw), enrollment.Secret) {
		t.Fatal("status leaked the seed")
	}
}

package api

import (
	"encoding/json"
	"net/http/httptest"
	"testing"

	"github.com/ctlplne/freightctl/internal/ldap"
	"github.com/ctlplne/freightctl/internal/oidc"
	"github.com/ctlplne/freightctl/internal/radius"
	"github.com/ctlplne/freightctl/internal/saml"
	"github.com/ctlplne/freightctl/internal/store"
)

// The sign-in page's list of ways in follows exactly what is configured,
// carries nothing but five booleans, and is never cached.
func TestSignInMethodsNameExactlyWhatIsConfigured(t *testing.T) {
	for _, c := range []struct {
		s    *Server
		want SignInMethods
	}{
		{&Server{}, SignInMethods{}},
		{&Server{oidc: &oidc.Handler{}, ldap: &ldap.Authenticator{}}, SignInMethods{OIDC: true, LDAP: true}},
		{&Server{saml: &saml.Handler{}, radius: &radius.Authenticator{}}, SignInMethods{SAML: true, RADIUS: true}},
		{&Server{passkeyOrigin: store.PasskeyOrigin{Origin: "https://files.example.test", RPID: "files.example.test"}}, SignInMethods{Passkeys: true}},
		{&Server{passkeyOrigin: store.PasskeyOrigin{Origin: "https://10.0.0.1", RPID: "10.0.0.1"}}, SignInMethods{}},
	} {
		w := httptest.NewRecorder()
		c.s.signInMethods(w, httptest.NewRequest("GET", "/v1/sign-in/methods", nil))
		var got SignInMethods
		var keys map[string]any
		if w.Code != 200 || w.Header().Get("Cache-Control") != "no-store" || json.Unmarshal(w.Body.Bytes(), &got) != nil ||
			json.Unmarshal(w.Body.Bytes(), &keys) != nil || len(keys) != 5 || got != c.want {
			t.Fatalf("%d %q %s, want %+v", w.Code, w.Header().Get("Cache-Control"), w.Body, c.want)
		}
	}
}

// A refused provider sign-in sends a person's page navigation back to the
// sign-in page with only the fixed code in the fragment; every other caller
// keeps the JSON refusal and its status.
func TestRefusedProviderSignInReturnsPagesToTheSignInPage(t *testing.T) {
	for _, c := range []struct {
		name, mode, dest, reason string
		status                   int
		location                 string
	}{
		{"page navigation", "navigate", "document", "oidc_no_delegated_role", 303, "/#sign-in-refused=oidc_no_delegated_role"},
		{"script", "cors", "empty", "oidc_no_delegated_role", 403, ""},
		{"frame", "navigate", "iframe", "saml_response_rejected", 403, ""},
		{"no fetch metadata", "", "", "saml_no_delegated_role", 403, ""},
		{"unexpected code shape", "navigate", "document", "Bad Code", 403, ""},
	} {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("GET", "/v1/oidc/callback", nil)
		if c.mode != "" {
			r.Header.Set("Sec-Fetch-Mode", c.mode)
			r.Header.Set("Sec-Fetch-Dest", c.dest)
		}
		refuseSignIn(w, r, 403, c.reason)
		var body map[string]any
		if w.Code != c.status || w.Header().Get("Location") != c.location {
			t.Fatalf("%s: %d %q", c.name, w.Code, w.Header().Get("Location"))
		}
		if c.status == 303 && w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("%s: a refusal redirect may be cached", c.name)
		}
		if c.status != 303 && (json.Unmarshal(w.Body.Bytes(), &body) != nil || body["error"] != c.reason) {
			t.Fatalf("%s: body %s", c.name, w.Body)
		}
	}
}

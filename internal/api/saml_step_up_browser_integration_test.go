//go:build integration && samlpeer && sharebrowser && (linux || darwin)

package api

import (
	"compress/flate"
	"context"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/audit"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/saml"
	"github.com/ctlplne/freightctl/internal/store"
)

// The SAML authentication context classes the step-up realm maps to its
// levels: silver is the password, gold adds the authenticator-app code.
const (
	samlSilver = "urn:freightctl:test:loa:silver"
	samlGold   = "urn:freightctl:test:loa:gold"
)

// TestSAMLStepUpThroughStockKeycloakNativeBrowser: freightctl can require the
// identity provider's own extra sign-in step over SAML. Stock Keycloak
// (pinned by digest) runs its documented step-up flow, and each freightctl
// service provider's client maps two SAML authentication context classes to
// its levels. One freightctl server requires the gold class: its
// AuthnRequest asks for it (RequestedAuthnContext, exact), Keycloak asks
// the person for the code, and the signed assertion's AuthnContextClassRef
// is checked before any account is touched. Because the AuthnRequest is
// unsigned, a person could strip that request on its way to Keycloak to dodge
// the code: the browser does exactly that, Keycloak stops at the password and
// signs a silver assertion, and freightctl refuses it with the reason in
// words, opening no session. (A class Keycloak's SAML client does not know is
// refused by Keycloak itself as an invalid request.) A real browser crosses
// sites both ways.
func TestSAMLStepUpThroughStockKeycloakNativeBrowser(t *testing.T) {
	if _, err := exec.LookPath("docker"); err != nil {
		t.Fatal("docker is required for the Keycloak peer")
	}
	ctx := context.Background()
	service, adminScope, _, _ := browserAPI(t, 10*time.Minute)
	private, err := os.MkdirTemp("../../.private", "freightctl-browser-saml-step-up-")
	if err != nil {
		t.Fatal(err)
	}
	if private, err = filepath.Abs(private); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if !t.Failed() {
			if err := os.RemoveAll(private); err != nil {
				t.Error(err)
			}
		}
	})
	managerPath := filepath.Join(private, "manager")
	if err = secure.WriteToken(managerPath); err != nil {
		t.Fatal(err)
	}
	manager, err := secure.ReadSecret(managerPath, 64)
	if err != nil {
		t.Fatal(err)
	}
	managerHash := secure.Digest(manager.Bytes)
	manager.Close()
	if _, err = service.DB.ChangeAccount(ctx, adminScope, "create-saml-step-up-manager", store.AccountCommand{Operation: "create", ID: secure.NewID(), CredentialHash: managerHash,
		Policy: &store.AccountPolicy{Label: "saml manager", Root: "/", Permissions: []string{"accounts_manage", "admin", "list", "read", "write"}}}); err != nil {
		t.Fatal(err)
	}
	cookieKey := filepath.Join(private, "cookie-key")
	if err = secure.WriteToken(cookieKey); err != nil {
		t.Fatal(err)
	}
	anaPW, anaOTP := secure.NewID(), "freightctl-totp-"+strings.ReplaceAll(secure.NewID(), "-", "")
	writeFile(t, filepath.Join(private, "ana.password"), anaPW)
	writeFile(t, filepath.Join(private, "ana.otp"), anaOTP)

	certFile, keyFile := filepath.Join(private, "tls.crt"), filepath.Join(private, "tls.key")
	if err = secure.DevCertificate(certFile, keyFile); err != nil {
		t.Fatal(err)
	}
	_, tlsConfig, err := secure.NativeProofTLS(certFile, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	type served struct {
		server  *httptest.Server
		handler http.Handler
		public  string
		entity  string
	}
	listen := func(name string) *served {
		s := &served{handler: http.NotFoundHandler()}
		s.server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { s.handler.ServeHTTP(w, r) }))
		s.server.TLS = tlsConfig
		s.server.Config.ReadHeaderTimeout = 5 * time.Second
		s.server.StartTLS()
		t.Cleanup(s.server.Close)
		s.public = strings.Replace(s.server.URL, "https://127.0.0.1:", "https://localhost:", 1)
		s.entity = s.public + "/saml/" + name
		return s
	}
	gold := listen("gold")
	apiCA := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: gold.server.Certificate().Raw})
	client := func(s *served) map[string]any {
		acs := s.public + saml.ACSPath
		return map[string]any{"clientId": s.entity, "protocol": "saml", "enabled": true, "frontchannelLogout": false, "redirectUris": []string{acs},
			"attributes": map[string]string{"saml.assertion.signature": "true", "saml.server.signature": "true", "saml.client.signature": "false",
				"saml.signature.algorithm": "RSA_SHA256", "saml_signature_canonicalization_method": "http://www.w3.org/2001/10/xml-exc-c14n#",
				"saml_name_id_format": "username", "saml.force.name.id.format": "true", "saml.authnstatement": "true", "saml.encrypt": "false",
				"saml_assertion_consumer_url_post": acs, "acr.loa.map": fmt.Sprintf(`{%q:1,%q:2}`, samlSilver, samlGold)},
			"protocolMappers": []map[string]any{
				{"name": "groups", "protocol": "saml", "protocolMapper": "saml-group-membership-mapper", "config": map[string]string{"attribute.name": "groups", "full.path": "false", "single": "false", "attribute.nameformat": "Basic"}},
				{"name": "email", "protocol": "saml", "protocolMapper": "saml-user-property-mapper", "config": map[string]string{"user.attribute": "email", "attribute.name": "email", "attribute.nameformat": "Basic"}}}}
	}
	kcBase, kcCA, idpPEM, trusting := startStepUpKeycloak(t, private, apiCA, []map[string]any{client(gold)}, anaPW, anaOTP)
	if idpPEM == nil {
		t.Fatal("the realm published no SAML signing certificate")
	}
	writeFile(t, filepath.Join(private, "idp.pem"), string(idpPEM))
	idpTrust, err := secure.NewSAMLTrust(idpPEM)
	if err != nil {
		t.Fatal(err)
	}
	logs := &lockedBuffer{}
	signer := func(s *served, class string) {
		t.Helper()
		cfg, err := saml.ParseConfig(strings.NewReader(fmt.Sprintf(`{"schema_version":1,"tenant":%q,"partner":%q,"idp_entity_id":%q,"idp_sso_url":%q,
"idp_certificate_file":%q,"idp_certificate_sha256":%q,"sp_entity_id":%q,"acs_url":%q,"manager_token_reference":%q,"cookie_key_reference":%q,
"account_lifetime_seconds":600,"require_authn_context":[%q],"roles":[{"group":"freightctl-operators","permissions":["list","read","write"],"namespace_root":"/"}]}`,
			adminScope.Tenant, adminScope.Partner, kcBase+"/realms/freightctl", kcBase+"/realms/freightctl/protocol/saml", filepath.Join(private, "idp.pem"),
			idpTrust.SHA256(), s.entity, s.public+saml.ACSPath, managerPath, cookieKey, class)))
		if err != nil {
			t.Fatal(err)
		}
		h, err := saml.New(cfg, service.DB)
		if err != nil {
			t.Fatal(err)
		}
		s.handler = NewWithOptions(service, &audit.Service{DB: service.DB}, Options{BrowserSessionLifetime: 10 * time.Minute, SAML: h, Logger: slog.New(slog.NewJSONHandler(logs, nil))})
	}
	signer(gold, samlGold)

	// The AuthnRequest asks for exactly the class freightctl requires.
	noFollow := &http.Client{Timeout: 10 * time.Second, Transport: trusting.Clone(), CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	for s, want := range map[*served]string{gold: samlGold} {
		resp, err := noFollow.Get(s.server.URL + saml.StartPath)
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
		resp.Body.Close()
		target, err := url.Parse(resp.Header.Get("Location"))
		if err != nil || !strings.HasPrefix(target.String(), kcBase+"/realms/freightctl/protocol/saml?") {
			t.Fatalf("start: %d %s", resp.StatusCode, resp.Header.Get("Location"))
		}
		compressed, _ := base64.StdEncoding.DecodeString(target.Query().Get("SAMLRequest"))
		raw, err := io.ReadAll(flate.NewReader(strings.NewReader(string(compressed))))
		if err != nil || !strings.Contains(string(raw), `<samlp:RequestedAuthnContext Comparison="exact"><saml:AuthnContextClassRef>`+want+`</saml:AuthnContextClassRef></samlp:RequestedAuthnContext>`) {
			t.Fatalf("request for %s: %s %v", want, raw, err)
		}
	}

	block, _ := pem.Decode(kcCA)
	if block == nil {
		t.Fatal("Keycloak certificate unreadable")
	}
	config, result := filepath.Join(private, "config.json"), filepath.Join(private, "result.json")
	wire, _ := json.Marshal(map[string]any{"button": "Sign in with single sign-on (SAML)", "gold_origin": gold.public, "strip_request": true,
		"certificate_der": base64.StdEncoding.EncodeToString(gold.server.Certificate().Raw), "provider_origin": kcBase, "provider_certificate_der": base64.StdEncoding.EncodeToString(block.Bytes),
		"ana_password": filepath.Join(private, "ana.password"), "ana_otp_secret": filepath.Join(private, "ana.otp"), "result": result})
	if err = os.WriteFile(config, wire, 0o600); err != nil {
		t.Fatal(err)
	}
	log, err := os.OpenFile(filepath.Join(private, "browser.log"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	run, cancel := context.WithTimeout(ctx, 180*time.Second)
	defer cancel()
	child := exec.CommandContext(run, "node", "../../scripts/provider-step-up-browser.mjs", config)
	child.Cancel = func() error { return child.Process.Signal(os.Interrupt) }
	child.WaitDelay = 5 * time.Second
	child.Stdout, child.Stderr = log, log
	runErr := child.Run()
	var observed struct {
		Phase     string `json:"phase"`
		AskedCode bool   `json:"asked_code"`
		SignedIn  bool   `json:"signed_in"`
		Stripped  bool   `json:"stripped"`
		Refused2  bool   `json:"refused_stripped"`
		StripCode *bool  `json:"stripped_asked_code"`
		InURL     bool   `json:"secret_in_url"`
		Axe       int    `json:"accessibility"`
		External  int    `json:"external_requests"`
	}
	raw, _ := os.ReadFile(result)
	if json.Unmarshal(raw, &observed) != nil || runErr != nil || observed.Phase != "complete" || !observed.AskedCode || !observed.SignedIn || !observed.Stripped ||
		!observed.Refused2 || observed.StripCode == nil || *observed.StripCode || observed.InURL || observed.Axe != 2 || observed.External != 0 {
		t.Fatalf("native SAML step-up proof failed at %q (%v), protected log %s; the servers said:\n%s", observed.Phase, runErr, filepath.Base(private), signInLines(logs))
	}
	// The refusal tells the operator what Keycloak did confirm.
	if said := signInLines(logs); strings.Count(said, `"saml_sign_in_refused","reason":"saml_mfa_required","authn_contexts":["`+samlSilver+`"]`) != 1 {
		t.Fatalf("the refusal does not say what was confirmed:\n%s", said)
	}

	// Exactly one browser session began, the gold one.
	tx, err := service.DB.Begin(ctx, adminScope)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Tx.Rollback(ctx)
	var history []string
	rows, err := tx.Tx.Query(ctx, `SELECT payload->>'state' FROM events WHERE kind='BrowserSessionChanged' ORDER BY happened_at,event_id`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var state string
		if err = rows.Scan(&state); err != nil {
			t.Fatal(err)
		}
		history = append(history, state)
	}
	if rows.Close(); rows.Err() != nil || !slices.Equal(history, []string{"active"}) {
		t.Fatalf("browser session history %v", history)
	}
}

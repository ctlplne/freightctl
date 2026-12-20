//go:build integration && samlpeer

package api

import (
	"bytes"
	"compress/flate"
	"context"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/audit"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/saml"
	"github.com/ctlplne/freightctl/internal/store"
)

// The independent party is stock Keycloak, pinned by digest (keycloakImage),
// acting as a SAML 2.0 identity provider with its own user store and groups.
// freightctl never calls Keycloak: the person's browser carries the request
// there and the signed response back. Group changes go through Keycloak's own
// admin REST API, as an operator would make them.

var (
	samlFormAction = regexp.MustCompile(`(?is)<form[^>]*method="post"[^>]*action="([^"]*)"|<form[^>]*action="([^"]*)"[^>]*method="post"`)
	samlInput      = regexp.MustCompile(`(?is)<input[^>]*name="([^"]+)"[^>]*value="([^"]*)"`)
	descriptorCert = regexp.MustCompile(`<(?:ds:|dsig:)?X509Certificate>([A-Za-z0-9+/=\s]+)</`)
)

// keycloakResponse plays the person's browser from an IdP URL carrying a
// SAMLRequest through Keycloak's login form to the auto-submitting POST
// form, and returns that form's action and SAMLResponse without posting it.
func keycloakResponse(t *testing.T, browser *http.Client, next, user, password string) (string, string) {
	t.Helper()
	for hops := 0; hops < 12; hops++ {
		resp, err := browser.Get(next)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		resp.Body.Close()
		base, _ := url.Parse(next)
		switch resp.StatusCode {
		case http.StatusFound, http.StatusSeeOther:
			loc, err := base.Parse(resp.Header.Get("Location"))
			if err != nil {
				t.Fatal(err)
			}
			next = loc.String()
			continue
		case http.StatusOK:
		default:
			t.Fatalf("unexpected %d at %s: %.600s", resp.StatusCode, next, body)
		}
		m := samlFormAction.FindSubmatch(body)
		if m == nil {
			t.Fatalf("no form at %s: %.600s", next, body)
		}
		page := body
		// A browser that already holds a Keycloak session goes straight to
		// the POST binding form; otherwise this is the login form.
		if !bytes.Contains(body, []byte(`name="SAMLResponse"`)) {
			action, err := base.Parse(html.UnescapeString(string(m[1]) + string(m[2])))
			if err != nil {
				t.Fatal(err)
			}
			post, err := browser.PostForm(action.String(), url.Values{"username": {user}, "password": {password}, "credentialId": {""}})
			if err != nil {
				t.Fatal(err)
			}
			page, _ = io.ReadAll(io.LimitReader(post.Body, 1<<20))
			post.Body.Close()
			if post.StatusCode != http.StatusOK {
				t.Fatalf("Keycloak login %s: %d %.600s", user, post.StatusCode, page)
			}
		}
		m = samlFormAction.FindSubmatch(page)
		if m == nil {
			t.Fatalf("no POST binding form after login: %.600s", page)
		}
		fields := map[string]string{}
		for _, in := range samlInput.FindAllSubmatch(page, -1) {
			fields[string(in[1])] = html.UnescapeString(string(in[2]))
		}
		if fields["SAMLResponse"] == "" {
			t.Fatalf("Keycloak did not answer with a SAMLResponse for %s: %.600s", user, page)
		}
		return html.UnescapeString(string(m[1]) + string(m[2])), fields["SAMLResponse"]
	}
	t.Fatal("too many redirects")
	return "", ""
}

func startSAML(t *testing.T, browser *http.Client, api string) (string, *http.Cookie) {
	t.Helper()
	resp, err := browser.Get(api + saml.StartPath)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Fatal("start:", resp.StatusCode)
	}
	var attempt *http.Cookie
	for _, c := range resp.Cookies() {
		if c.Name == saml.LoginCookie {
			attempt = c
		}
	}
	return resp.Header.Get("Location"), attempt
}

func postACS(t *testing.T, client *http.Client, acs, response string, cookie *http.Cookie) *http.Response {
	t.Helper()
	r, err := http.NewRequest(http.MethodPost, acs, strings.NewReader(url.Values{"SAMLResponse": {response}}.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Origin", "null")
	if cookie != nil {
		r.AddCookie(cookie)
	}
	resp, err := client.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func requestID(t *testing.T, idpURL string) string {
	t.Helper()
	u, err := url.Parse(idpURL)
	if err != nil {
		t.Fatal(err)
	}
	compressed, err := base64.StdEncoding.DecodeString(u.Query().Get("SAMLRequest"))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := io.ReadAll(flate.NewReader(bytes.NewReader(compressed)))
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(` ID="(_[A-Za-z0-9_-]+)"`).FindSubmatch(raw)
	if m == nil {
		t.Fatalf("request without ID: %s", raw)
	}
	return string(m[1])
}

// editResponse decodes a posted response, applies one textual edit and
// re-encodes it, as an attacker holding the form would.
func editResponse(t *testing.T, response string, pattern *regexp.Regexp, replacement string) string {
	t.Helper()
	raw, err := base64.StdEncoding.DecodeString(response)
	if err != nil {
		t.Fatal(err)
	}
	edited := pattern.ReplaceAll(raw, []byte(replacement))
	if bytes.Equal(edited, raw) {
		t.Fatalf("edit %s did not apply to %.600s", pattern, raw)
	}
	return base64.StdEncoding.EncodeToString(edited)
}

// keycloakPerson is a Keycloak user for the realm import; an empty group
// leaves the person in no group.
type keycloakPerson struct{ name, password, group string }

// startKeycloak runs the pinned stock Keycloak image as a task-owned
// container (1 GiB, one CPU, loopback HTTPS with a task-owned certificate)
// whose "freightctl" realm holds the given people, the operator and auditor
// groups, and one SAML client per entity ID posting to acs. It waits for the
// realm's SAML descriptor and returns the base URL, the IdP signing
// certificate (PEM) and a transport that trusts freightctl (apiCA) and
// Keycloak.
func startKeycloak(t *testing.T, dir string, apiCA []byte, acs, adminPW string, entities []string, people []keycloakPerson) (string, []byte, *http.Transport) {
	t.Helper()
	var err error
	kcDir := filepath.Join(dir, "keycloak")
	// Keycloak runs as its own uid. Chmod after Mkdir: CI runs with umask
	// 077, which would leave the mounted directories closed to it.
	for _, d := range []string{kcDir, filepath.Join(kcDir, "import")} {
		if err = os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
		if err = os.Chmod(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err = secure.DevCertificate(filepath.Join(kcDir, "tls.crt"), filepath.Join(kcDir, "tls.key")); err != nil {
		t.Fatal(err)
	}
	kcPort := freePort(t)
	kcBase := fmt.Sprintf("https://127.0.0.1:%d", kcPort)
	client := func(entity string) map[string]any {
		return map[string]any{"clientId": entity, "protocol": "saml", "enabled": true, "frontchannelLogout": false, "redirectUris": []string{acs},
			"attributes": map[string]string{"saml.assertion.signature": "true", "saml.server.signature": "true", "saml.client.signature": "false",
				"saml.signature.algorithm": "RSA_SHA256", "saml_signature_canonicalization_method": "http://www.w3.org/2001/10/xml-exc-c14n#",
				"saml_name_id_format": "username", "saml.force.name.id.format": "true", "saml.authnstatement": "true", "saml.encrypt": "false",
				"saml_assertion_consumer_url_post": acs},
			"protocolMappers": []map[string]any{
				{"name": "groups", "protocol": "saml", "protocolMapper": "saml-group-membership-mapper", "config": map[string]string{"attribute.name": "groups", "full.path": "false", "single": "false", "attribute.nameformat": "Basic"}},
				{"name": "email", "protocol": "saml", "protocolMapper": "saml-user-property-mapper", "config": map[string]string{"user.attribute": "email", "attribute.name": "email", "attribute.nameformat": "Basic"}}}}
	}
	person := func(p keycloakPerson) map[string]any {
		groups := []string{}
		if p.group != "" {
			groups = append(groups, "/"+p.group)
		}
		return map[string]any{"username": p.name, "enabled": true, "email": p.name + "@example.test", "emailVerified": true, "firstName": p.name, "lastName": "Example",
			"credentials": []map[string]any{{"type": "password", "value": p.password, "temporary": false}}, "groups": groups}
	}
	var users, clients []map[string]any
	for _, p := range people {
		users = append(users, person(p))
	}
	for _, e := range entities {
		clients = append(clients, client(e))
	}
	realm, _ := json.Marshal(map[string]any{"realm": "freightctl", "enabled": true,
		"groups":  []map[string]string{{"name": "freightctl-operators"}, {"name": "freightctl-auditors"}},
		"users":   users,
		"clients": clients})
	writeFile(t, filepath.Join(kcDir, "import", "freightctl-realm.json"), string(realm))
	for _, f := range []string{"tls.crt", "tls.key", "import/freightctl-realm.json"} {
		if err = os.Chmod(filepath.Join(kcDir, f), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	name := "freightctl-saml-keycloak-" + secure.NewID()[:8]
	kcLog, err := os.Create(filepath.Join(dir, "keycloak.log"))
	if err != nil {
		t.Fatal(err)
	}
	kc := exec.Command("docker", "run", "--rm", "--name", name, "--memory", "1g", "--cpus", "1",
		"-p", fmt.Sprintf("127.0.0.1:%d:8443", kcPort), "-v", kcDir+":/etc/freightctl-keycloak:ro", "-v", filepath.Join(kcDir, "import")+":/opt/keycloak/data/import:ro",
		"-e", "KC_BOOTSTRAP_ADMIN_USERNAME=freightctl-admin", "-e", "KC_BOOTSTRAP_ADMIN_PASSWORD="+adminPW,
		"-e", "JAVA_OPTS_KC_HEAP=-XX:MaxRAMPercentage=50 -XX:InitialRAMPercentage=10",
		keycloakImage, "start-dev", "--import-realm", "--http-enabled=false", "--https-port=8443", "--hostname="+kcBase,
		"--https-certificate-file=/etc/freightctl-keycloak/tls.crt", "--https-certificate-key-file=/etc/freightctl-keycloak/tls.key")
	kc.Stdout, kc.Stderr = kcLog, kcLog
	if err = kc.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = exec.Command("docker", "stop", "--time", "10", name).Run()
		_ = kc.Wait()
		kcLog.Close()
		if t.Failed() {
			b, _ := os.ReadFile(filepath.Join(dir, "keycloak.log"))
			if len(b) > 8000 {
				b = b[len(b)-8000:]
			}
			t.Logf("keycloak log tail:\n%s", b)
		}
	})
	kcCA, err := os.ReadFile(filepath.Join(kcDir, "tls.crt"))
	if err != nil {
		t.Fatal(err)
	}
	trust, err := secure.TLSConfigWithRoots(append(append([]byte{}, apiCA...), kcCA...))
	if err != nil {
		t.Fatal(err)
	}
	trusting := &http.Transport{TLSClientConfig: trust}
	plain := &http.Client{Timeout: 10 * time.Second, Transport: trusting.Clone()}
	var descriptor []byte
	for i := 0; ; i++ {
		resp, err := plain.Get(kcBase + "/realms/freightctl/protocol/saml/descriptor")
		if err == nil {
			descriptor, _ = io.ReadAll(io.LimitReader(resp.Body, 1<<20))
			resp.Body.Close()
			if resp.StatusCode == 200 {
				break
			}
		}
		if i > 360 {
			t.Fatal("Keycloak did not become ready")
		}
		time.Sleep(500 * time.Millisecond)
	}
	m := descriptorCert.FindSubmatch(descriptor)
	if m == nil {
		t.Fatalf("no signing certificate in descriptor: %.600s", descriptor)
	}
	der, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(string(m[1])), ""))
	if err != nil {
		t.Fatal(err)
	}
	idpPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	return kcBase, idpPEM, trusting
}

func TestSAMLSignInThroughStockKeycloak(t *testing.T) {
	if _, err := exec.LookPath("docker"); err != nil {
		t.Fatal("docker is required for the Keycloak peer")
	}
	ctx := context.Background()
	service, adminScope, _, _ := browserAPI(t, time.Minute)
	dir := t.TempDir()
	anaPW, benPW, adminPW := secure.NewID(), secure.NewID(), secure.NewID()

	// A limited manager: an account administrator at / holding read, list
	// and write but not audit_read, so it can delegate only those.
	managerPath := filepath.Join(dir, "manager")
	if err := secure.WriteToken(managerPath); err != nil {
		t.Fatal(err)
	}
	manager, err := secure.ReadSecret(managerPath, 64)
	if err != nil {
		t.Fatal(err)
	}
	managerHash := secure.Digest(manager.Bytes)
	manager.Close()
	if _, err = service.DB.ChangeAccount(ctx, adminScope, "create-saml-manager", store.AccountCommand{Operation: "create", ID: secure.NewID(), CredentialHash: managerHash,
		Policy: &store.AccountPolicy{Label: "saml manager", Root: "/", Permissions: []string{"accounts_manage", "admin", "list", "read", "write"}}}); err != nil {
		t.Fatal(err)
	}
	cookieKey := filepath.Join(dir, "cookie-key")
	if err = secure.WriteToken(cookieKey); err != nil {
		t.Fatal(err)
	}

	// freightctl's HTTPS listener comes first: Keycloak's client registration
	// names its entity ID and ACS URL.
	var handler http.Handler = http.NotFoundHandler()
	api := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { handler.ServeHTTP(w, r) }))
	api.StartTLS()
	t.Cleanup(api.Close)
	apiCA := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: api.Certificate().Raw})
	spEntity, otherEntity, acs := api.URL+"/saml", api.URL+"/other-sp", api.URL+saml.ACSPath

	kcBase, idpPEM, trusting := startKeycloak(t, dir, apiCA, acs, adminPW, []string{spEntity, otherEntity},
		[]keycloakPerson{{"ana", anaPW, "freightctl-operators"}, {"ben", benPW, "freightctl-auditors"}})
	plain := &http.Client{Timeout: 10 * time.Second, Transport: trusting.Clone()}
	writeFile(t, filepath.Join(dir, "idp.pem"), string(idpPEM))
	idpTrust, err := secure.NewSAMLTrust(idpPEM)
	if err != nil {
		t.Fatal(err)
	}

	newHandler := func(sp, certFile, pin string) (*saml.Handler, error) {
		config := fmt.Sprintf(`{"schema_version":1,"tenant":%q,"partner":%q,"idp_entity_id":%q,"idp_sso_url":%q,
"idp_certificate_file":%q,"idp_certificate_sha256":%q,"sp_entity_id":%q,"acs_url":%q,"manager_token_reference":%q,"cookie_key_reference":%q,
"roles":[{"group":"freightctl-operators","permissions":["list","read","write"],"namespace_root":"/"},
{"group":"freightctl-auditors","permissions":["audit_read","read"],"namespace_root":"/"}]}`,
			adminScope.Tenant, adminScope.Partner, kcBase+"/realms/freightctl", kcBase+"/realms/freightctl/protocol/saml", certFile, pin, sp, acs, managerPath, cookieKey)
		cfg, err := saml.ParseConfig(strings.NewReader(config))
		if err != nil {
			t.Fatal(err)
		}
		return saml.New(cfg, service.DB)
	}
	signer, err := newHandler(spEntity, filepath.Join(dir, "idp.pem"), idpTrust.SHA256())
	if err != nil {
		t.Fatal(err)
	}
	serve := func(h *saml.Handler) {
		handler = NewWithOptions(service, &audit.Service{DB: service.DB}, Options{BrowserSessionLifetime: time.Minute, SAML: h})
	}
	serve(signer)
	newBrowser := func() *http.Client {
		jar, _ := cookiejar.New(nil)
		return &http.Client{Jar: jar, Timeout: 20 * time.Second, Transport: trusting.Clone(),
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	signInSAML := func(user, password string) (*http.Response, string, string) {
		browser := newBrowser()
		idpURL, _ := startSAML(t, browser, api.URL)
		action, response := keycloakResponse(t, browser, idpURL, user, password)
		if action != acs {
			t.Fatalf("Keycloak posts to %s, not %s", action, acs)
		}
		r, _ := http.NewRequest(http.MethodPost, action, strings.NewReader(url.Values{"SAMLResponse": {response}}.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		resp, err := browser.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		return resp, response, idpURL
	}

	// 0. The SP metadata names this entity and its one POST consumer.
	resp, err := plain.Get(api.URL + saml.MetadataPath)
	if err != nil {
		t.Fatal(err)
	}
	meta, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || !bytes.Contains(meta, []byte(`entityID="`+spEntity+`"`)) || !bytes.Contains(meta, []byte(`Location="`+acs+`"`)) {
		t.Fatalf("metadata: %d %s", resp.StatusCode, meta)
	}

	// 1. Ana is in freightctl-operators: Keycloak's signed assertion becomes a
	// Strict browser session with exactly the delegated permissions. The
	// attempt cookie is __Host-, Secure, HttpOnly and SameSite=None so it
	// accompanies the IdP's cross-site POST.
	probe := newBrowser()
	_, attempt := startSAML(t, probe, api.URL)
	if attempt == nil || !attempt.Secure || !attempt.HttpOnly || attempt.SameSite != http.SameSiteNoneMode || attempt.Path != "/" || attempt.Domain != "" || attempt.MaxAge != 600 {
		t.Fatal("attempt cookie attributes:", attempt)
	}
	resp, anaResponse, _ := signInSAML("ana", anaPW)
	if code := ""; resp.StatusCode != http.StatusSeeOther {
		code = errorCode(t, resp)
		t.Fatal("ana sign-in refused:", resp.StatusCode, code)
	}
	resp.Body.Close()
	anaCookie := sessionCookie(resp)
	cleared := false
	for _, c := range resp.Cookies() {
		cleared = cleared || c.Name == saml.LoginCookie && c.MaxAge < 0
	}
	if !cleared {
		t.Fatal("the ACS did not clear the attempt cookie")
	}
	if resp.Header.Get("Location") != "/" || anaCookie == nil || !anaCookie.Secure || !anaCookie.HttpOnly || anaCookie.SameSite != http.SameSiteStrictMode {
		t.Fatalf("ana sign-in: %d %v", resp.StatusCode, resp.Header)
	}
	status, identity := currentIdentity(t, plain, api.URL, anaCookie)
	if status != 200 || identity == nil || !slices.Equal(identity.Permissions, []string{"list", "read", "write"}) || identity.Actor == "" {
		t.Fatalf("ana identity: %d %+v", status, identity)
	}
	anaActor := identity.Actor
	if want := signer.AccountID("ana"); !strings.Contains(identity.Actor, want) {
		t.Fatalf("ana actor %q is not the SAML account %s", identity.Actor, want)
	}

	// 2. Replay. Without an attempt cookie the ACS refuses before reading the
	// response. With someone else's fresh attempt cookie (an attacker logging
	// a victim into the attacker's account, or reusing a stolen form) the
	// genuine signed response answers the wrong request.
	resp = postACS(t, plain, acs, anaResponse, nil)
	if code := errorCode(t, resp); resp.StatusCode != 400 || code != "saml_state_invalid" || sessionCookie(resp) != nil {
		t.Fatal("replay without attempt:", resp.StatusCode, code)
	}
	_, other := startSAML(t, newBrowser(), api.URL)
	resp = postACS(t, plain, acs, anaResponse, other)
	if code := errorCode(t, resp); resp.StatusCode != 401 || code != "saml_response_rejected" || sessionCookie(resp) != nil {
		t.Fatal("cross-attempt replay:", resp.StatusCode, code)
	}

	// 3. An assertion edited after Keycloak signed it is refused, even when
	// it answers this browser's own request.
	tamper := newBrowser()
	idpURL, own := startSAML(t, tamper, api.URL)
	_, response := keycloakResponse(t, tamper, idpURL, "ben", benPW)
	edited := editResponse(t, response, regexp.MustCompile(`(<(?:saml:)?NameID[^>]*>)ben(<)`), "${1}ana${2}")
	resp = postACS(t, plain, acs, edited, own)
	if code := errorCode(t, resp); resp.StatusCode != 401 || code != "saml_response_rejected" || sessionCookie(resp) != nil {
		t.Fatal("tampered assertion:", resp.StatusCode, code)
	}
	// Moving the group attribute value is just as fatal.
	idpURL, own = startSAML(t, tamper, api.URL)
	_, response = keycloakResponse(t, tamper, idpURL, "ben", benPW)
	edited = editResponse(t, response, regexp.MustCompile(`>freightctl-auditors<`), ">freightctl-operators<")
	resp = postACS(t, plain, acs, edited, own)
	if code := errorCode(t, resp); resp.StatusCode != 401 || code != "saml_response_rejected" {
		t.Fatal("tampered groups:", resp.StatusCode, code)
	}

	// 4. A genuine assertion Keycloak issued to another service provider, in
	// answer to this browser's own request ID and posted to this ACS, is
	// refused because its audience is the other SP.
	cross := newBrowser()
	idpURL, own = startSAML(t, cross, api.URL)
	id := requestID(t, idpURL)
	forged := `<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="` + id +
		`" Version="2.0" IssueInstant="` + time.Now().UTC().Format("2006-01-02T15:04:05Z") + `" Destination="` + kcBase + `/realms/freightctl/protocol/saml" AssertionConsumerServiceURL="` + acs +
		`" ProtocolBinding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"><saml:Issuer>` + otherEntity + `</saml:Issuer></samlp:AuthnRequest>`
	var deflated bytes.Buffer
	w, _ := flate.NewWriter(&deflated, flate.BestCompression)
	_, _ = w.Write([]byte(forged))
	_ = w.Close()
	_, response = keycloakResponse(t, cross, kcBase+"/realms/freightctl/protocol/saml?"+url.Values{"SAMLRequest": {base64.StdEncoding.EncodeToString(deflated.Bytes())}}.Encode(), "ana", anaPW)
	raw, _ := base64.StdEncoding.DecodeString(response)
	if !bytes.Contains(raw, []byte(otherEntity+"</")) || !bytes.Contains(raw, []byte(`InResponseTo="`+id+`"`)) {
		t.Fatalf("cross-SP setup did not yield an assertion for the other SP: %.800s", raw)
	}
	resp = postACS(t, plain, acs, response, own)
	if code := errorCode(t, resp); resp.StatusCode != 401 || code != "saml_response_rejected" || sessionCookie(resp) != nil {
		t.Fatal("cross-SP assertion:", resp.StatusCode, code)
	}

	// 5. Ben's group delegates audit_read, which the manager does not hold:
	// the account command is refused, so no account and no session exist.
	resp, _, _ = signInSAML("ben", benPW)
	if code := errorCode(t, resp); resp.StatusCode != 403 || sessionCookie(resp) != nil {
		t.Fatal("ben over-delegation:", resp.StatusCode, code)
	}

	// 6. Signing in again with the same groups renews: the session of the
	// replaced credential ends, but ana keeps her authority revision, so
	// approvals she gave, endpoints she receives through and offers waiting
	// for her still apply.
	status, beforeRenewal := currentIdentity(t, plain, api.URL, anaCookie)
	if status != 200 || beforeRenewal == nil {
		t.Fatal("ana's first session before her second sign-in:", status)
	}
	resp, _, _ = signInSAML("ana", anaPW)
	resp.Body.Close()
	renewed := sessionCookie(resp)
	if resp.StatusCode != http.StatusSeeOther || renewed == nil {
		t.Fatal("ana's second sign-in:", resp.StatusCode)
	}
	if status, afterRenewal := currentIdentity(t, plain, api.URL, renewed); status != 200 || afterRenewal.Actor != anaActor || afterRenewal.AuthorityRevision != beforeRenewal.AuthorityRevision {
		t.Fatalf("a sign-in with unchanged groups moved her authority: %d %+v (was %d)", status, afterRenewal, beforeRenewal.AuthorityRevision)
	}
	if status, _ := currentIdentity(t, plain, api.URL, anaCookie); status != 401 {
		t.Fatal("the session of the replaced credential survived:", status)
	}
	anaCookie = renewed

	// 7. Removing ana from the group in Keycloak refuses her next sign-in and
	// ends the session she already has; re-adding her restores the same
	// account.
	admin := keycloakAdmin{t: t, client: plain, base: kcBase, user: "freightctl-admin", pass: adminPW}
	admin.membership("ana", "freightctl-operators", false)
	resp, _, _ = signInSAML("ana", anaPW)
	if code := errorCode(t, resp); resp.StatusCode != 403 || code != "saml_no_delegated_role" {
		t.Fatal("ana after removal:", resp.StatusCode, code)
	}
	if status, _ := currentIdentity(t, plain, api.URL, anaCookie); status != 401 {
		t.Fatal("ana's earlier session survived group removal:", status)
	}
	admin.membership("ana", "freightctl-operators", true)
	resp, _, _ = signInSAML("ana", anaPW)
	resp.Body.Close()
	restored := sessionCookie(resp)
	if resp.StatusCode != http.StatusSeeOther || restored == nil {
		t.Fatal("ana restore:", resp.StatusCode)
	}
	if status, identity = currentIdentity(t, plain, api.URL, restored); status != 200 || identity.Actor != anaActor {
		t.Fatalf("restored identity: %d %+v (want actor %s)", status, identity, anaActor)
	}

	// 8. Pinning. A configuration whose pin does not match the certificate
	// file does not start. A freightctl pinned to a different certificate
	// refuses Keycloak's genuine assertion.
	if _, err = newHandler(spEntity, filepath.Join(dir, "idp.pem"), strings.Repeat("0", 64)); err == nil {
		t.Fatal("mismatched pin accepted")
	}
	strangerDir := filepath.Join(dir, "stranger")
	if err = os.Mkdir(strangerDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err = secure.DevCertificate(filepath.Join(strangerDir, "c.pem"), filepath.Join(strangerDir, "k.pem")); err != nil {
		t.Fatal(err)
	}
	strangerPEM, _ := os.ReadFile(filepath.Join(strangerDir, "c.pem"))
	strangerTrust, err := secure.NewSAMLTrust(strangerPEM)
	if err != nil {
		t.Fatal(err)
	}
	stranger, err := newHandler(spEntity, filepath.Join(strangerDir, "c.pem"), strangerTrust.SHA256())
	if err != nil {
		t.Fatal(err)
	}
	serve(stranger)
	resp, _, _ = signInSAML("ana", anaPW)
	if code := errorCode(t, resp); resp.StatusCode != 401 || code != "saml_response_rejected" || sessionCookie(resp) != nil {
		t.Fatal("assertion accepted under another pin:", resp.StatusCode, code)
	}
	serve(signer)

	// 9. The ACS takes one bounded urlencoded form and nothing else.
	_, own = startSAML(t, newBrowser(), api.URL)
	for name, body := range map[string]string{"duplicate": "SAMLResponse=a&SAMLResponse=b", "extra field": "SAMLResponse=a&Other=b", "empty": "", "oversized": "SAMLResponse=" + strings.Repeat("A", saml.MaxForm)} {
		r, _ := http.NewRequest(http.MethodPost, acs, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.AddCookie(own)
		resp, err := plain.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		if code := errorCode(t, resp); resp.StatusCode != 400 || code != "invalid_saml_request" {
			t.Fatalf("%s form: %d %s", name, resp.StatusCode, code)
		}
	}
	serve(nil)
	for _, path := range []string{saml.StartPath, saml.MetadataPath} {
		resp, err := plain.Get(api.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		if code := errorCode(t, resp); resp.StatusCode != 404 || code != "saml_not_configured" {
			t.Fatalf("%s without SAML: %d %s", path, resp.StatusCode, code)
		}
	}
	resp = postACS(t, plain, acs, anaResponse, own)
	if code := errorCode(t, resp); resp.StatusCode != 404 || code != "saml_not_configured" {
		t.Fatalf("ACS without SAML: %d %s", resp.StatusCode, code)
	}
}

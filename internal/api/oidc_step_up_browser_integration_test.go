//go:build integration && keycloakpeer && sharebrowser && (linux || darwin)

package api

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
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
	"github.com/ctlplne/freightctl/internal/oidc"
	"github.com/ctlplne/freightctl/internal/store"
)

// TestOIDCStepUpThroughStockKeycloakNativeBrowser: freightctl can require the
// identity provider's own extra sign-in step. Stock Keycloak (pinned by
// digest) runs its documented step-up flow: level 1 is the password, level 2
// adds the code from an authenticator app, acr "silver" and "gold" name the
// levels, and its AMR mapper lists the methods used ("pwd", "otp"). One
// freightctl server requires acr "gold" and amr "otp": it asks for gold
// (acr_values), Keycloak asks the person for the code, and both claims are
// checked before any account is touched. A second requires an acr Keycloak
// never issues; a third requires only amr "otp", so Keycloak, asked for
// nothing, stops at the password. Both refuse the same person with the
// reason in words, opening no session. A real browser does all three,
// crossing sites.
func TestOIDCStepUpThroughStockKeycloakNativeBrowser(t *testing.T) {
	if _, err := exec.LookPath("docker"); err != nil {
		t.Fatal("docker is required for the Keycloak peer")
	}
	ctx := context.Background()
	service, adminScope, _, _ := browserAPI(t, 10*time.Minute)
	private, err := os.MkdirTemp("../../.private", "freightctl-browser-oidc-step-up-")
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
	if _, err = service.DB.ChangeAccount(ctx, adminScope, "create-step-up-manager", store.AccountCommand{Operation: "create", ID: secure.NewID(), CredentialHash: managerHash,
		Policy: &store.AccountPolicy{Label: "oidc manager", Root: "/", Permissions: []string{"accounts_manage", "admin", "list", "read", "write"}}}); err != nil {
		t.Fatal(err)
	}
	cookieKey := filepath.Join(private, "cookie-key")
	if err = secure.WriteToken(cookieKey); err != nil {
		t.Fatal(err)
	}
	clientSecret := secure.NewID() + secure.NewID()
	writeFile(t, filepath.Join(private, "client-secret"), clientSecret)
	anaPW, anaOTP := secure.NewID(), "freightctl-totp-"+strings.ReplaceAll(secure.NewID(), "-", "")
	writeFile(t, filepath.Join(private, "ana.password"), anaPW)
	writeFile(t, filepath.Join(private, "ana.otp"), anaOTP)

	// Two freightctl HTTPS listeners, reached as localhost: Keycloak must
	// know both callbacks before it starts.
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
	}
	listen := func() *served {
		s := &served{handler: http.NotFoundHandler()}
		s.server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { s.handler.ServeHTTP(w, r) }))
		s.server.TLS = tlsConfig
		s.server.Config.ReadHeaderTimeout = 5 * time.Second
		s.server.StartTLS()
		t.Cleanup(s.server.Close)
		s.public = strings.Replace(s.server.URL, "https://127.0.0.1:", "https://localhost:", 1)
		return s
	}
	gold, platinum, otpOnly := listen(), listen(), listen()
	apiCA := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: gold.server.Certificate().Raw})
	kcBase, kcCA, trusting := startStepUpKeycloak(t, private, apiCA, []string{gold.public + oidc.CallbackPath, platinum.public + oidc.CallbackPath, otpOnly.public + oidc.CallbackPath},
		clientSecret, anaPW, anaOTP)
	writeFile(t, filepath.Join(private, "issuer-ca.pem"), string(kcCA))
	// requires is the configuration's requirement fields, as JSON members.
	signer := func(s *served, requires string) {
		t.Helper()
		cfg, err := oidc.ParseConfig(strings.NewReader(fmt.Sprintf(`{"schema_version":1,"tenant":%q,"partner":%q,"issuer":%q,"client_id":"freightctl",
"client_secret_reference":%q,"redirect_url":%q,"issuer_ca_file":%q,"manager_token_reference":%q,"cookie_key_reference":%q,
"extra_scopes":["email"],"account_lifetime_seconds":600,%s,
"roles":[{"group":"freightctl-operators","permissions":["list","read","write"],"namespace_root":"/"}]}`,
			adminScope.Tenant, adminScope.Partner, kcBase+"/realms/freightctl", filepath.Join(private, "client-secret"), s.public+oidc.CallbackPath,
			filepath.Join(private, "issuer-ca.pem"), managerPath, cookieKey, requires)))
		if err != nil {
			t.Fatal(err)
		}
		h, err := oidc.New(cfg, service.DB)
		if err != nil {
			t.Fatal(err)
		}
		s.handler = NewWithOptions(service, &audit.Service{DB: service.DB}, Options{BrowserSessionLifetime: 10 * time.Minute, OIDC: h})
	}
	signer(gold, `"require_acr":["gold"],"require_amr":["otp"]`)
	signer(platinum, `"require_acr":["platinum"]`)
	signer(otpOnly, `"require_amr":["otp"]`)

	// Each server asks Keycloak for exactly the class it requires, and one
	// that requires only a method asks for no class at all.
	noFollow := &http.Client{Timeout: 10 * time.Second, Transport: trusting.Clone(), CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	for s, want := range map[*served]string{gold: "gold", platinum: "platinum", otpOnly: ""} {
		resp, err := noFollow.Get(s.server.URL + oidc.StartPath)
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
		resp.Body.Close()
		target, err := url.Parse(resp.Header.Get("Location"))
		if err != nil || resp.StatusCode != http.StatusFound || !strings.HasPrefix(target.String(), kcBase+"/realms/freightctl/") || target.Query().Get("acr_values") != want ||
			target.Query().Has("acr_values") != (want != "") {
			t.Fatalf("start for %s: %d %s", want, resp.StatusCode, resp.Header.Get("Location"))
		}
	}

	block, _ := pem.Decode(kcCA)
	if block == nil {
		t.Fatal("Keycloak certificate unreadable")
	}
	config, result := filepath.Join(private, "config.json"), filepath.Join(private, "result.json")
	wire, _ := json.Marshal(map[string]any{"gold_origin": gold.public, "platinum_origin": platinum.public, "otp_origin": otpOnly.public,
		"certificate_der": base64.StdEncoding.EncodeToString(gold.server.Certificate().Raw),
		"provider_origin": kcBase, "provider_certificate_der": base64.StdEncoding.EncodeToString(block.Bytes),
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
	child := exec.CommandContext(run, "node", "../../scripts/oidc-step-up-browser.mjs", config)
	child.Cancel = func() error { return child.Process.Signal(os.Interrupt) }
	child.WaitDelay = 5 * time.Second
	child.Stdout, child.Stderr = log, log
	runErr := child.Run()
	var observed struct {
		Phase       string `json:"phase"`
		AskedCode   bool   `json:"asked_code"`
		SignedIn    bool   `json:"signed_in"`
		Refused     bool   `json:"refused"`
		RefusedCode *bool  `json:"refused_asked_code"`
		RefusedOTP  bool   `json:"refused_without_otp"`
		OTPCode     *bool  `json:"otp_only_asked_code"`
		InURL       bool   `json:"secret_in_url"`
		Axe         int    `json:"accessibility"`
		External    int    `json:"external_requests"`
	}
	raw, _ := os.ReadFile(result)
	if json.Unmarshal(raw, &observed) != nil || runErr != nil || observed.Phase != "complete" || !observed.AskedCode || !observed.SignedIn || !observed.Refused ||
		observed.RefusedCode == nil || *observed.RefusedCode || !observed.RefusedOTP || observed.OTPCode == nil || *observed.OTPCode ||
		observed.InURL || observed.Axe != 3 || observed.External != 0 {
		t.Fatalf("native OIDC step-up proof failed at %q (%v), protected log %s", observed.Phase, runErr, filepath.Base(private))
	}
	// Keycloak ignores a class it does not know and stops at the password:
	// asking is a request, and only freightctl's own checks refuse.
	t.Logf("Keycloak asked for the code when gold was required; for platinum, and with only amr otp required, it stopped at the password and freightctl refused")

	// Exactly one browser session began, the gold one: the refusal opened
	// nothing.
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

// startStepUpKeycloak runs the pinned stock Keycloak image as a task-owned
// container (1 GiB, one CPU, loopback HTTPS with a task-owned certificate)
// whose "freightctl" realm holds Keycloak's documented step-up browser flow:
// a conditional level 1 (password) and level 2 (the authenticator-app code),
// with acr "silver" and "gold" mapped to them for the freightctl client, and
// the AMR mapper naming each step that ran ("pwd", "otp"). Ana is an
// operator with a password and a TOTP credential. It waits for the
// realm's discovery document and returns the base URL, Keycloak's
// certificate (PEM) and a transport that trusts freightctl and Keycloak.
func startStepUpKeycloak(t *testing.T, dir string, apiCA []byte, callbacks []string, clientSecret, anaPW, anaOTP string) (string, []byte, *http.Transport) {
	t.Helper()
	kcDir := filepath.Join(dir, "keycloak")
	for _, d := range []string{kcDir, filepath.Join(kcDir, "import")} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := secure.DevCertificate(filepath.Join(kcDir, "tls.crt"), filepath.Join(kcDir, "tls.key")); err != nil {
		t.Fatal(err)
	}
	kcPort := freePort(t)
	kcBase := fmt.Sprintf("https://127.0.0.1:%d", kcPort)
	step := func(authenticator string, priority int, extra map[string]any) map[string]any {
		e := map[string]any{"authenticator": authenticator, "requirement": "REQUIRED", "priority": priority, "authenticatorFlow": false, "userSetupAllowed": false}
		for k, v := range extra {
			e[k] = v
		}
		return e
	}
	sub := func(alias string, priority int, requirement string) map[string]any {
		return map[string]any{"flowAlias": alias, "requirement": requirement, "priority": priority, "authenticatorFlow": true, "userSetupAllowed": false}
	}
	flow := func(alias string, top bool, executions ...map[string]any) map[string]any {
		return map[string]any{"alias": alias, "description": alias, "providerId": "basic-flow", "topLevel": top, "builtIn": false, "authenticationExecutions": executions}
	}
	realm, _ := json.Marshal(map[string]any{"realm": "freightctl", "enabled": true,
		"otpPolicyType": "totp", "otpPolicyAlgorithm": "HmacSHA1", "otpPolicyDigits": 6, "otpPolicyPeriod": 30, "otpPolicyLookAheadWindow": 1,
		"browserFlow": "freightctl step-up",
		"authenticationFlows": []map[string]any{
			flow("freightctl step-up", true, step("auth-cookie", 10, map[string]any{"requirement": "ALTERNATIVE"}), sub("freightctl step-up forms", 20, "ALTERNATIVE")),
			flow("freightctl step-up forms", false, sub("freightctl level 1", 10, "CONDITIONAL"), sub("freightctl level 2", 20, "CONDITIONAL")),
			flow("freightctl level 1", false, step("conditional-level-of-authentication", 10, map[string]any{"authenticatorConfig": "level-1"}),
				step("auth-username-password-form", 20, map[string]any{"authenticatorConfig": "says-pwd"})),
			flow("freightctl level 2", false, step("conditional-level-of-authentication", 10, map[string]any{"authenticatorConfig": "level-2"}),
				step("auth-otp-form", 20, map[string]any{"authenticatorConfig": "says-otp"})),
		},
		"authenticatorConfig": []map[string]any{
			{"alias": "level-1", "config": map[string]string{"loa-condition-level": "1", "loa-max-age": "36000"}},
			{"alias": "level-2", "config": map[string]string{"loa-condition-level": "2", "loa-max-age": "0"}},
			// The amr value each step contributes, for the AMR mapper.
			{"alias": "says-pwd", "config": map[string]string{"default.reference.value": "pwd", "default.reference.maxAge": "36000"}},
			{"alias": "says-otp", "config": map[string]string{"default.reference.value": "otp", "default.reference.maxAge": "0"}},
		},
		"groups": []map[string]string{{"name": "freightctl-operators"}},
		"users": []map[string]any{{"username": "ana", "enabled": true, "email": "ana@example.test", "emailVerified": true, "firstName": "Ana", "lastName": "Example",
			"groups": []string{"/freightctl-operators"},
			"credentials": []map[string]any{
				{"type": "password", "value": anaPW, "temporary": false},
				{"type": "otp", "userLabel": "phone", "secretData": `{"value":"` + anaOTP + `"}`,
					"credentialData": `{"subType":"totp","digits":6,"counter":0,"period":30,"algorithm":"HmacSHA1"}`}}}},
		"clients": []map[string]any{{"clientId": "freightctl", "protocol": "openid-connect", "enabled": true, "publicClient": false, "secret": clientSecret,
			"standardFlowEnabled": true, "directAccessGrantsEnabled": false, "implicitFlowEnabled": false, "redirectUris": callbacks,
			"attributes": map[string]string{"pkce.code.challenge.method": "S256", "acr.loa.map": `{"silver":1,"gold":2}`},
			"protocolMappers": []map[string]any{{"name": "groups", "protocol": "openid-connect", "protocolMapper": "oidc-group-membership-mapper",
				"config": map[string]string{"claim.name": "groups", "full.path": "false", "id.token.claim": "true", "access.token.claim": "false", "userinfo.token.claim": "false"}},
				{"name": "amr", "protocol": "openid-connect", "protocolMapper": "oidc-amr-mapper", "config": map[string]string{"id.token.claim": "true", "access.token.claim": "false"}}}}},
	})
	writeFile(t, filepath.Join(kcDir, "import", "freightctl-realm.json"), string(realm))
	for _, f := range []string{"tls.crt", "tls.key", "import/freightctl-realm.json"} {
		if err := os.Chmod(filepath.Join(kcDir, f), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	name := "freightctl-step-up-keycloak-" + secure.NewID()[:8]
	kcLog, err := os.Create(filepath.Join(dir, "keycloak.log"))
	if err != nil {
		t.Fatal(err)
	}
	kc := exec.Command("docker", "run", "--rm", "--name", name, "--memory", "1g", "--cpus", "1",
		"-p", fmt.Sprintf("127.0.0.1:%d:8443", kcPort), "-v", kcDir+":/etc/freightctl-keycloak:ro", "-v", filepath.Join(kcDir, "import")+":/opt/keycloak/data/import:ro",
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
	for i := 0; ; i++ {
		resp, err := plain.Get(kcBase + "/realms/freightctl/.well-known/openid-configuration")
		if err == nil {
			io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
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
	return kcBase, kcCA, trusting
}

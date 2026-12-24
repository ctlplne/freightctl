//go:build integration && samlpeer && sharebrowser && (linux || darwin)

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

// A real browser follows the sign-in page's SAML button through stock
// Keycloak (pinned by digest): the Redirect binding out, Keycloak's own login
// page, and its auto-submitting POST binding back to the ACS, crossing sites both ways. A person in no
// delegated group comes back to the sign-in page with the reason in words;
// an operator lands in the workspace on the Strict session cookie, which
// survives a reload and ends on sign-out.
func TestSAMLSignInNativeBrowserFollowsTheProviderButton(t *testing.T) {
	if _, err := exec.LookPath("docker"); err != nil {
		t.Fatal("docker is required for the Keycloak peer")
	}
	ctx := context.Background()
	service, adminScope, _, _ := browserAPI(t, 10*time.Minute)
	private, err := os.MkdirTemp("../../.private", "freightctl-browser-saml-")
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
	anaPW, carlPW, adminPW := secure.NewID(), secure.NewID(), secure.NewID()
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
	if _, err = service.DB.ChangeAccount(ctx, adminScope, "create-saml-manager", store.AccountCommand{Operation: "create", ID: secure.NewID(), CredentialHash: managerHash,
		Policy: &store.AccountPolicy{Label: "saml manager", Root: "/", Permissions: []string{"accounts_manage", "admin", "list", "read", "write"}}}); err != nil {
		t.Fatal(err)
	}
	cookieKey := filepath.Join(private, "cookie-key")
	if err = secure.WriteToken(cookieKey); err != nil {
		t.Fatal(err)
	}

	// freightctl's HTTPS listener comes first: Keycloak's client registration
	// names its entity ID and ACS URL.
	certFile, keyFile := filepath.Join(private, "tls.crt"), filepath.Join(private, "tls.key")
	if err = secure.DevCertificate(certFile, keyFile); err != nil {
		t.Fatal(err)
	}
	_, tlsConfig, err := secure.NativeProofTLS(certFile, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	var handler http.Handler = http.NotFoundHandler()
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { handler.ServeHTTP(w, r) }))
	server.TLS = tlsConfig
	server.Config.ReadHeaderTimeout = 5 * time.Second
	server.StartTLS()
	defer server.Close()
	apiCA := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	// The browser reaches freightctl as localhost and Keycloak as 127.0.0.1:
	// two sites, so the POST back to the ACS is cross-site as in a real
	// deployment.
	public := strings.Replace(server.URL, "https://127.0.0.1:", "https://localhost:", 1)
	spEntity, acs := public+"/saml", public+saml.ACSPath
	// Ana is an operator; carl is a Keycloak user in no group.
	kcBase, idpPEM, trusting := startKeycloak(t, private, apiCA, acs, adminPW, []string{spEntity},
		[]keycloakPerson{{"ana", anaPW, "freightctl-operators"}, {"carl", carlPW, ""}})
	writeFile(t, filepath.Join(private, "idp.pem"), string(idpPEM))
	idpTrust, err := secure.NewSAMLTrust(idpPEM)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := saml.ParseConfig(strings.NewReader(fmt.Sprintf(`{"schema_version":1,"tenant":%q,"partner":%q,"idp_entity_id":%q,"idp_sso_url":%q,
"idp_certificate_file":%q,"idp_certificate_sha256":%q,"sp_entity_id":%q,"acs_url":%q,"manager_token_reference":%q,"cookie_key_reference":%q,
"account_lifetime_seconds":600,"roles":[{"group":"freightctl-operators","permissions":["list","read","write"],"namespace_root":"/"}]}`,
		adminScope.Tenant, adminScope.Partner, kcBase+"/realms/freightctl", kcBase+"/realms/freightctl/protocol/saml", filepath.Join(private, "idp.pem"),
		idpTrust.SHA256(), spEntity, acs, managerPath, cookieKey)))
	if err != nil {
		t.Fatal(err)
	}
	signer, err := saml.New(cfg, service.DB)
	if err != nil {
		t.Fatal(err)
	}
	handler = NewWithOptions(service, &audit.Service{DB: service.DB}, Options{BrowserSessionLifetime: 10 * time.Minute, SAML: signer})

	plain := &http.Client{Timeout: 10 * time.Second, Transport: trusting.Clone()}
	resp, err := plain.Get(server.URL + "/v1/sign-in/methods")
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<10))
	resp.Body.Close()
	var methods map[string]any
	if resp.StatusCode != 200 || json.Unmarshal(raw, &methods) != nil || !sameAnswer(methods, map[string]any{"oidc": false, "saml": true, "ldap": false, "radius": false, "passkeys": false}) {
		t.Fatalf("methods: %d %s", resp.StatusCode, raw)
	}

	writeFile(t, filepath.Join(private, "ana.password"), anaPW)
	writeFile(t, filepath.Join(private, "carl.password"), carlPW)
	kcCert, err := os.ReadFile(filepath.Join(private, "keycloak", "tls.crt"))
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(kcCert)
	if block == nil {
		t.Fatal("keycloak certificate unreadable")
	}
	config, result := filepath.Join(private, "config.json"), filepath.Join(private, "result.json")
	wire, _ := json.Marshal(map[string]any{"origin": public, "certificate_der": base64.StdEncoding.EncodeToString(server.Certificate().Raw),
		"provider": "saml", "provider_origin": kcBase, "provider_certificate_der": base64.StdEncoding.EncodeToString(block.Bytes), "provider_user_field": "username",
		"ana_password": filepath.Join(private, "ana.password"), "carl_password": filepath.Join(private, "carl.password"), "result": result})
	if err = os.WriteFile(config, wire, 0o600); err != nil {
		t.Fatal(err)
	}
	log, err := os.OpenFile(filepath.Join(private, "browser.log"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	run, cancel := context.WithTimeout(ctx, 150*time.Second)
	defer cancel()
	child := exec.CommandContext(run, "node", "../../scripts/provider-sign-in-browser.mjs", config)
	child.Cancel = func() error { return child.Process.Signal(os.Interrupt) }
	child.WaitDelay = 5 * time.Second
	child.Stdout, child.Stderr = log, log
	runErr := child.Run()
	var observed struct {
		Phase     string `json:"phase"`
		Choices   bool   `json:"choices"`
		NoRole    bool   `json:"no_role"`
		SignedIn  bool   `json:"signed_in"`
		Restored  bool   `json:"restored"`
		SignedOut bool   `json:"signed_out"`
		InURL     bool   `json:"password_in_url"`
		Axe       int    `json:"accessibility"`
		External  int    `json:"external_requests"`
	}
	raw, _ = os.ReadFile(result)
	if json.Unmarshal(raw, &observed) != nil || runErr != nil || observed.Phase != "complete" || !observed.Choices || !observed.NoRole ||
		!observed.SignedIn || !observed.Restored || !observed.SignedOut || observed.InURL || observed.Axe != 2 || observed.External != 0 {
		t.Fatalf("native SAML sign-in proof failed at %q (%v), protected log %s", observed.Phase, runErr, filepath.Base(private))
	}

	// Exactly one browser session began, for ana, and sign-out ended it:
	// carl's refusal opened nothing.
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
	if rows.Close(); rows.Err() != nil || !slices.Equal(history, []string{"active", "revoked"}) {
		t.Fatalf("browser session history %v", history)
	}
}

//go:build integration && oidcpeer && sharebrowser && (linux || darwin)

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

// A real browser follows the sign-in page's provider button through stock
// Dex (pinned by digest) and stock OpenLDAP, crossing sites both ways. A person in no delegated group
// comes back to the sign-in page with the reason in words, not raw JSON; an
// operator lands in the workspace on the Strict session cookie, which
// survives a reload and ends on sign-out.
func TestOIDCSignInNativeBrowserFollowsTheProviderButton(t *testing.T) {
	if _, err := exec.LookPath("docker"); err != nil {
		t.Fatal("docker is required for the Dex peer")
	}
	ctx := context.Background()
	service, adminScope, _, _ := browserAPI(t, 10*time.Minute)
	private, err := os.MkdirTemp("../../.private", "freightctl-browser-oidc-")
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
	rootPW := secure.NewID()
	pw := map[string]string{"ana": secure.NewID(), "carl": secure.NewID()}
	// Ana is an operator; carl is in the directory but in no delegated group.
	ldapPort := startSlapd(t, filepath.Join(private, "ldap"), rootPW, pw, map[string][]string{"freightctl-operators": {"ana"}}, "")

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
	if _, err = service.DB.ChangeAccount(ctx, adminScope, "create-oidc-manager", store.AccountCommand{Operation: "create", ID: secure.NewID(), CredentialHash: managerHash,
		Policy: &store.AccountPolicy{Label: "oidc manager", Root: "/", Permissions: []string{"accounts_manage", "admin", "list", "read", "write"}}}); err != nil {
		t.Fatal(err)
	}
	cookieKey := filepath.Join(private, "cookie-key")
	if err = secure.WriteToken(cookieKey); err != nil {
		t.Fatal(err)
	}
	clientSecret := secure.NewID() + secure.NewID()
	writeFile(t, filepath.Join(private, "client-secret"), clientSecret)

	// freightctl's HTTPS listener comes first: Dex must know its callback.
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
	// The browser reaches freightctl as localhost and Dex as 127.0.0.1: two
	// sites, so the return trip is cross-site as in a real deployment.
	public := strings.Replace(server.URL, "https://127.0.0.1:", "https://localhost:", 1)
	issuer, dexCA, trusting := startDex(t, private, apiCA, public+oidc.CallbackPath, clientSecret, ldapPort, rootPW)
	writeFile(t, filepath.Join(private, "issuer-ca.pem"), string(dexCA))
	cfg, err := oidc.ParseConfig(strings.NewReader(fmt.Sprintf(`{"schema_version":1,"tenant":%q,"partner":%q,"issuer":%q,"client_id":"freightctl",
"client_secret_reference":%q,"redirect_url":%q,"issuer_ca_file":%q,"manager_token_reference":%q,"cookie_key_reference":%q,
"extra_scopes":["email","groups","profile"],"account_lifetime_seconds":600,
"roles":[{"group":"freightctl-operators","permissions":["list","read","write"],"namespace_root":"/"}]}`,
		adminScope.Tenant, adminScope.Partner, issuer, filepath.Join(private, "client-secret"), public+oidc.CallbackPath, filepath.Join(private, "issuer-ca.pem"), managerPath, cookieKey)))
	if err != nil {
		t.Fatal(err)
	}
	signer, err := oidc.New(cfg, service.DB)
	if err != nil {
		t.Fatal(err)
	}
	handler = NewWithOptions(service, &audit.Service{DB: service.DB}, Options{BrowserSessionLifetime: 10 * time.Minute, OIDC: signer})

	// The methods answer names the provider and nothing else.
	plain := &http.Client{Timeout: 10 * time.Second, Transport: trusting.Clone()}
	resp, err := plain.Get(server.URL + "/v1/sign-in/methods")
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<10))
	resp.Body.Close()
	var methods map[string]any
	if resp.StatusCode != 200 || json.Unmarshal(raw, &methods) != nil || !sameAnswer(methods, map[string]any{"oidc": true, "saml": false, "ldap": false, "radius": false, "passkeys": false}) {
		t.Fatalf("methods: %d %s", resp.StatusCode, raw)
	}

	for name, p := range pw {
		writeFile(t, filepath.Join(private, name+".password"), p)
	}
	block, _ := pem.Decode(dexCA)
	dex, err := url.Parse(issuer)
	if block == nil || err != nil {
		t.Fatal("dex certificate or issuer unreadable")
	}
	config, result := filepath.Join(private, "config.json"), filepath.Join(private, "result.json")
	wire, _ := json.Marshal(map[string]any{"origin": public, "certificate_der": base64.StdEncoding.EncodeToString(server.Certificate().Raw),
		"provider": "oidc", "provider_origin": "https://" + dex.Host, "provider_certificate_der": base64.StdEncoding.EncodeToString(block.Bytes), "provider_user_field": "login",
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
		t.Fatalf("native OIDC sign-in proof failed at %q (%v), protected log %s", observed.Phase, runErr, filepath.Base(private))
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

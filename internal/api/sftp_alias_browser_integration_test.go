//go:build integration && sharebrowser && (linux || darwin)

package api

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/audit"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
)

// TestSFTPLoginNamesNativeBrowserSetsANameOnce serves the embedded UI from
// the real HTTPS API on real PostgreSQL and drives it with a real sandboxed
// Chromium-family browser: a manager gives an account a short SFTP login
// name, the name is listed, and the account is not offered for a second
// one. PostgreSQL must hold exactly that name for that account.
func TestSFTPLoginNamesNativeBrowserSetsANameOnce(t *testing.T) {
	service, scope, _, _ := browserAPI(t, 10*time.Minute)
	ctx, cancel := context.WithTimeout(t.Context(), 150*time.Second)
	defer cancel()
	private, err := os.MkdirTemp("../../.private", "freightctl-browser-alias-")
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
	certFile, keyFile := filepath.Join(private, "tls.crt"), filepath.Join(private, "tls.key")
	if err = secure.DevCertificate(certFile, keyFile); err != nil {
		t.Fatal(err)
	}
	_, tlsConfig, err := secure.NativeProofTLS(certFile, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(NewWithOptions(service, &audit.Service{DB: service.DB}, Options{BrowserSessionLifetime: 10 * time.Minute}))
	server.TLS = tlsConfig
	server.Config.ReadHeaderTimeout = 5 * time.Second
	server.StartTLS()
	defer server.Close()
	credential := filepath.Join(private, "manager.credential")
	if err = secure.WriteToken(credential); err != nil {
		t.Fatal(err)
	}
	token, err := secure.ReadSecret(credential, 64)
	if err != nil {
		t.Fatal(err)
	}
	manager := store.Scope{Tenant: scope.Tenant, Partner: scope.Partner, TokenHash: secure.Digest(token.Bytes)}
	if _, err = service.DB.ChangeAccount(ctx, scope, "alias-manager", store.AccountCommand{Operation: "create", ID: secure.NewID(), CredentialHash: manager.TokenHash,
		Policy: &store.AccountPolicy{Label: "Login manager", Root: "/", Permissions: []string{"admin", "accounts_manage", "read", "write", "list"}}}); err != nil {
		t.Fatal(err)
	}
	token.Close()
	acme := secure.NewID()
	if _, err = service.DB.ChangeAccount(ctx, scope, "alias-acme", store.AccountCommand{Operation: "create", ID: acme, CredentialHash: secure.Digest([]byte("acme " + secure.NewID())),
		Policy: &store.AccountPolicy{Label: "Acme Supplier", Root: "/", Permissions: []string{"read", "write", "list"}}}); err != nil {
		t.Fatal(err)
	}
	config, result := filepath.Join(private, "config.json"), filepath.Join(private, "result.json")
	wire, _ := json.Marshal(map[string]any{"origin": server.URL, "certificate_der": base64.StdEncoding.EncodeToString(server.Certificate().Raw),
		"tenant": scope.Tenant, "partner": scope.Partner, "credential": credential, "result": result})
	if err = os.WriteFile(config, wire, 0o600); err != nil {
		t.Fatal(err)
	}
	log, err := os.OpenFile(filepath.Join(private, "browser.log"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	child := exec.CommandContext(ctx, "node", "../../scripts/sftp-alias-browser.mjs", config)
	child.Cancel = func() error { return child.Process.Signal(os.Interrupt) }
	child.WaitDelay = 5 * time.Second
	child.Stdout, child.Stderr = log, log
	runErr := child.Run()
	var observed struct {
		Phase    string `json:"phase"`
		Browser  string `json:"browser"`
		Node     string `json:"node"`
		Named    bool   `json:"named"`
		Listed   bool   `json:"listed"`
		Second   bool   `json:"second_refused"`
		Axe      int    `json:"accessibility"`
		External int    `json:"external_requests"`
	}
	raw, _ := os.ReadFile(result)
	if json.Unmarshal(raw, &observed) != nil || runErr != nil || observed.Phase != "complete" || !observed.Named || !observed.Listed || !observed.Second || observed.Axe != 1 || observed.External != 0 {
		t.Fatalf("native SFTP login name proof failed at %q (%v), protected log %s", observed.Phase, runErr, filepath.Base(private))
	}
	page, err := service.DB.SFTPLoginAliases(ctx, manager, "", 10)
	if err != nil || len(page.Aliases) != 1 || page.Aliases[0].Alias != "acme" || page.Aliases[0].AccountID != acme {
		t.Fatal("login names", err, page)
	}
	t.Logf("sandboxed %s, Node %s: a manager gave an account the SFTP login name acme once, saw it listed and was not offered a second; %d axe check",
		observed.Browser, observed.Node, observed.Axe)
}

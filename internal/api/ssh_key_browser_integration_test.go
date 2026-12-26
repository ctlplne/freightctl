//go:build integration && sharebrowser && (linux || darwin)

package api

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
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

// TestSSHKeysNativeBrowserAddsAndRemovesThem serves the embedded UI from the real
// HTTPS API on real PostgreSQL and drives it with a real sandboxed Chromium-family
// browser. A partner is stopped before a private key leaves the browser, adds two
// public ones and removes one of them, and a manager sees the other. PostgreSQL then
// lets exactly that one sign in.
func TestSSHKeysNativeBrowserAddsAndRemovesThem(t *testing.T) {
	service, scope, _, _ := browserAPI(t, 10*time.Minute)
	ctx, cancel := context.WithTimeout(t.Context(), 150*time.Second)
	defer cancel()
	private, err := os.MkdirTemp("../../.private", "freightctl-browser-ssh-keys-")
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
	person := func(name, label string, permissions ...string) (string, string) {
		t.Helper()
		credential := filepath.Join(private, name)
		if err := secure.WriteToken(credential); err != nil {
			t.Fatal(err)
		}
		token, err := secure.ReadSecret(credential, 64)
		if err != nil {
			t.Fatal(err)
		}
		defer token.Close()
		id := secure.NewID()
		if _, err = service.DB.ChangeAccount(ctx, scope, "make-"+name, store.AccountCommand{Operation: "create", ID: id, CredentialHash: secure.Digest(token.Bytes),
			Policy: &store.AccountPolicy{Label: label, Root: "/", Permissions: permissions}}); err != nil {
			t.Fatal(err)
		}
		return credential, id
	}
	partner, acme := person("partner", "Acme Supplier", "list", "read", "write")
	manager, _ := person("manager", "Key manager", "accounts_manage", "admin", "list", "read", "write")
	pair := func(comment string) (string, secure.SSHPublic) {
		t.Helper()
		file := filepath.Join(private, comment)
		if out, err := exec.CommandContext(ctx, "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", comment, "-f", file).CombinedOutput(); err != nil {
			t.Fatal(err, string(out))
		}
		block, err := exec.CommandContext(ctx, "ssh-keygen", "-e", "-m", "RFC4716", "-f", file+".pub").Output()
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(file+".putty", block, 0o600); err != nil {
			t.Fatal(err)
		}
		public, err := secure.ReadSSHPublic(file + ".pub")
		if err != nil {
			t.Fatal(err)
		}
		return file, public
	}
	laptop, first := pair("anna@laptop")
	backup, second := pair("backup")
	username := scope.Tenant + "." + scope.Partner + "." + acme
	config, result := filepath.Join(private, "config.json"), filepath.Join(private, "result.json")
	wire, _ := json.Marshal(map[string]any{"origin": server.URL, "certificate_der": base64.StdEncoding.EncodeToString(server.Certificate().Raw),
		"tenant": scope.Tenant, "partner": scope.Partner, "credential": partner, "manager": manager, "laptop": laptop, "server": backup, "username": username, "result": result})
	if err = os.WriteFile(config, wire, 0o600); err != nil {
		t.Fatal(err)
	}
	log, err := os.OpenFile(filepath.Join(private, "browser.log"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	child := exec.CommandContext(ctx, "node", "../../scripts/ssh-key-browser.mjs", config)
	child.Cancel = func() error { return child.Process.Signal(os.Interrupt) }
	child.WaitDelay = 5 * time.Second
	child.Stdout, child.Stderr = log, log
	runErr := child.Run()
	var observed struct {
		Phase     string `json:"phase"`
		Browser   string `json:"browser"`
		Node      string `json:"node"`
		Stopped   bool   `json:"private_stopped"`
		Recovered bool   `json:"recovered"`
		Added     int    `json:"added"`
		Removed   bool   `json:"removed"`
		Managed   bool   `json:"managed"`
		Axe       int    `json:"accessibility"`
		External  int    `json:"external_requests"`
	}
	raw, _ := os.ReadFile(result)
	if json.Unmarshal(raw, &observed) != nil || runErr != nil || observed.Phase != "complete" || !observed.Stopped || !observed.Recovered || observed.Added != 2 || !observed.Removed || !observed.Managed || observed.Axe != 1 || observed.External != 0 {
		t.Fatalf("native SSH key proof failed at %q (%v), protected log %s", observed.Phase, runErr, filepath.Base(private))
	}
	if _, err = service.DB.AllowSSHKey(ctx, username, second); err != nil {
		t.Fatal("the key that was added does not sign in:", err)
	}
	if _, err = service.DB.AllowSSHKey(ctx, username, first); !errors.Is(err, store.ErrUnauthorized) {
		t.Fatal("the key that was removed signs in:", err)
	}
	t.Logf("sandboxed %s, Node %s: a partner added two keys, recovered a lost reply and removed one key. No private key left the browser. A manager saw the other key. %d axe check",
		observed.Browser, observed.Node, observed.Axe)
}

//go:build integration && radiuspeer && sharebrowser && (linux || darwin)

package api

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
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
	"github.com/ctlplne/freightctl/internal/radius"
	"github.com/ctlplne/freightctl/internal/store"
)

// A real browser signs in through the sign-in page's password-and-code form
// against stock FreeRADIUS over RadSec (TLS 1.3): the password earns the
// server's question, and the code from the person's authenticator app (the
// script computes it from the seed, as the app would) earns the session.
func TestRADIUSSignInNativeBrowserAsksForTheCode(t *testing.T) {
	ctx := context.Background()
	service, adminScope, _, _ := browserAPI(t, 10*time.Minute)
	private, err := os.MkdirTemp("../../.private", "freightctl-browser-radius-")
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
	seed := func() []byte { b, _ := secure.RADIUSRandom(20); return b }
	// Ana is an operator; carl is accepted by the server but carries no Class.
	users := map[string]radiusUser{
		"ana":  {secure.NewID(), seed(), "freightctl-operators"},
		"carl": {secure.NewID(), seed(), ""},
	}
	p := startRADIUS(t, users)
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
	if _, err = service.DB.ChangeAccount(ctx, adminScope, "create-radius-manager", store.AccountCommand{Operation: "create", ID: secure.NewID(), CredentialHash: managerHash,
		Policy: &store.AccountPolicy{Label: "radius manager", Root: "/", Permissions: []string{"accounts_manage", "admin", "list", "read", "write"}}}); err != nil {
		t.Fatal(err)
	}
	tlsDir := filepath.Join(p.dir, "tls")
	cfg, err := radius.ParseConfig(strings.NewReader(fmt.Sprintf(`{"schema_version":1,"tenant":%q,"partner":%q,"address":"127.0.0.1:%s","server_name":"radius.freightctl.test",
"ca_file":%q,"client_certificate_file":%q,"client_key_reference":%q,"manager_token_reference":%q,"account_lifetime_seconds":600,
"roles":[{"group":"freightctl-operators","permissions":["list","read","write"],"namespace_root":"/"}]}`,
		adminScope.Tenant, adminScope.Partner, p.port, filepath.Join(tlsDir, "service-ca.pem"), filepath.Join(tlsDir, "service-client.pem"),
		filepath.Join(tlsDir, "service-client.key"), managerPath)))
	if err != nil {
		t.Fatal(err)
	}
	authenticator, err := radius.New(cfg, service.DB)
	if err != nil {
		t.Fatal(err)
	}

	certFile, keyFile := filepath.Join(private, "tls.crt"), filepath.Join(private, "tls.key")
	if err = secure.DevCertificate(certFile, keyFile); err != nil {
		t.Fatal(err)
	}
	_, tlsConfig, err := secure.NativeProofTLS(certFile, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(NewWithOptions(service, &audit.Service{DB: service.DB}, Options{BrowserSessionLifetime: 10 * time.Minute, RADIUS: authenticator}))
	server.TLS = tlsConfig
	server.Config.ReadHeaderTimeout = 5 * time.Second
	server.StartTLS()
	defer server.Close()

	resp, err := server.Client().Get(server.URL + "/v1/sign-in/methods")
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<10))
	resp.Body.Close()
	var methods map[string]any
	if resp.StatusCode != 200 || json.Unmarshal(raw, &methods) != nil || !sameAnswer(methods, map[string]any{"oidc": false, "saml": false, "ldap": false, "radius": true, "passkeys": false}) {
		t.Fatalf("methods: %d %s", resp.StatusCode, raw)
	}

	for name, u := range users {
		writeFile(t, filepath.Join(private, name+".password"), u.password)
		writeFile(t, filepath.Join(private, name+".seed"), hex.EncodeToString(u.seed))
	}
	config, result := filepath.Join(private, "config.json"), filepath.Join(private, "result.json")
	wire, _ := json.Marshal(map[string]any{"origin": server.URL, "certificate_der": base64.StdEncoding.EncodeToString(server.Certificate().Raw),
		"ana_password": filepath.Join(private, "ana.password"), "carl_password": filepath.Join(private, "carl.password"),
		"ana_seed": filepath.Join(private, "ana.seed"), "carl_seed": filepath.Join(private, "carl.seed"), "result": result})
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
	child := exec.CommandContext(run, "node", "../../scripts/radius-sign-in-browser.mjs", config)
	child.Cancel = func() error { return child.Process.Signal(os.Interrupt) }
	child.WaitDelay = 5 * time.Second
	child.Stdout, child.Stderr = log, log
	runErr := child.Run()
	var observed struct {
		Phase     string `json:"phase"`
		Choices   bool   `json:"choices"`
		Refused   bool   `json:"refused"`
		WrongCode bool   `json:"wrong_code"`
		SignedIn  bool   `json:"signed_in"`
		Restored  bool   `json:"restored"`
		SignedOut bool   `json:"signed_out"`
		NoRole    bool   `json:"no_role"`
		InURL     bool   `json:"password_in_url"`
		Axe       int    `json:"accessibility"`
		External  int    `json:"external_requests"`
	}
	raw, _ = os.ReadFile(result)
	if json.Unmarshal(raw, &observed) != nil || runErr != nil || observed.Phase != "complete" || !observed.Choices || !observed.Refused || !observed.WrongCode ||
		!observed.SignedIn || !observed.Restored || !observed.SignedOut || !observed.NoRole || observed.InURL || observed.Axe != 2 || observed.External != 0 {
		t.Fatalf("native RADIUS sign-in proof failed at %q (%v), protected log %s", observed.Phase, runErr, filepath.Base(private))
	}

	// Exactly one browser session began, for ana, and sign-out ended it: the
	// refused password, the wrong code and carl's refusal opened nothing.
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

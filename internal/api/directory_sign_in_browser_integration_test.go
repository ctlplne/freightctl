//go:build integration && ldappeer && sharebrowser && (linux || darwin)

package api

import (
	"context"
	"encoding/base64"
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
	"github.com/ctlplne/freightctl/internal/ldap"
	"github.com/ctlplne/freightctl/internal/store"
)

// A real browser signs in with a directory password through the sign-in
// page's directory form. The directory is stock OpenLDAP behind stock nginx
// (TLS 1.3); the server is the real HTTPS API on real PostgreSQL. The page
// learns from GET /v1/sign-in/methods that this server has a directory and
// no identity provider, so it shows the form and no provider buttons.
func TestDirectorySignInNativeBrowserUsesTheDirectoryForm(t *testing.T) {
	ctx := context.Background()
	service, adminScope, _, _ := browserAPI(t, 10*time.Minute)
	private, err := os.MkdirTemp("../../.private", "freightctl-browser-directory-")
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
	rootPW, readerPW := secure.NewID(), secure.NewID()
	pw := map[string]string{"ana": secure.NewID(), "carl": secure.NewID()}
	reader := fmt.Sprintf("dn: cn=reader,dc=freightctl,dc=test\nobjectClass: inetOrgPerson\ncn: reader\nsn: reader\nuserPassword: %s\n\n", ssha(t, readerPW))
	// Ana is an operator; carl is in the directory but in no delegated group.
	ldapPort := startSlapd(t, filepath.Join(private, "ldap"), rootPW, pw, map[string][]string{"freightctl-operators": {"ana"}}, reader)
	tls13, _, ca := startNginxTLS(t, filepath.Join(private, "nginx"), ldapPort)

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
	if _, err = service.DB.ChangeAccount(ctx, adminScope, "create-ldap-manager", store.AccountCommand{Operation: "create", ID: secure.NewID(), CredentialHash: managerHash,
		Policy: &store.AccountPolicy{Label: "ldap manager", Root: "/", Permissions: []string{"accounts_manage", "admin", "list", "read", "write"}}}); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(private, "reader-password"), readerPW)
	writeFile(t, filepath.Join(private, "ca.pem"), string(ca))
	cfg, err := ldap.ParseConfig(strings.NewReader(fmt.Sprintf(`{"schema_version":1,"tenant":%q,"partner":%q,"url":"ldaps://127.0.0.1:%d","ca_file":%q,
"bind_dn":"cn=reader,dc=freightctl,dc=test","bind_password_reference":%q,
"user_base_dn":"ou=people,dc=freightctl,dc=test","group_base_dn":"ou=groups,dc=freightctl,dc=test",
"manager_token_reference":%q,"account_lifetime_seconds":600,
"roles":[{"group":"freightctl-operators","permissions":["list","read","write"],"namespace_root":"/"}]}`,
		adminScope.Tenant, adminScope.Partner, tls13, filepath.Join(private, "ca.pem"), filepath.Join(private, "reader-password"), managerPath)))
	if err != nil {
		t.Fatal(err)
	}
	authenticator, err := ldap.New(cfg, service.DB)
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
	server := httptest.NewUnstartedServer(NewWithOptions(service, &audit.Service{DB: service.DB}, Options{BrowserSessionLifetime: 10 * time.Minute, LDAP: authenticator}))
	server.TLS = tlsConfig
	server.Config.ReadHeaderTimeout = 5 * time.Second
	server.StartTLS()
	defer server.Close()

	// The methods answer names what this server offers and nothing else.
	resp, err := server.Client().Get(server.URL + "/v1/sign-in/methods")
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<10))
	resp.Body.Close()
	var methods map[string]any
	if resp.StatusCode != 200 || resp.Header.Get("Cache-Control") != "no-store" || json.Unmarshal(raw, &methods) != nil ||
		!sameAnswer(methods, map[string]any{"oidc": false, "saml": false, "ldap": true, "radius": false, "passkeys": false}) {
		t.Fatalf("methods: %d %q %s", resp.StatusCode, resp.Header.Get("Cache-Control"), raw)
	}

	for name, p := range pw {
		writeFile(t, filepath.Join(private, name+".password"), p)
	}
	config, result := filepath.Join(private, "config.json"), filepath.Join(private, "result.json")
	wire, _ := json.Marshal(map[string]any{"origin": server.URL, "certificate_der": base64.StdEncoding.EncodeToString(server.Certificate().Raw),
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
	child := exec.CommandContext(run, "node", "../../scripts/directory-sign-in-browser.mjs", config)
	child.Cancel = func() error { return child.Process.Signal(os.Interrupt) }
	child.WaitDelay = 5 * time.Second
	child.Stdout, child.Stderr = log, log
	runErr := child.Run()
	var observed struct {
		Phase     string `json:"phase"`
		Choices   bool   `json:"choices"`
		Refused   bool   `json:"refused"`
		NoRole    bool   `json:"no_role"`
		SignedIn  bool   `json:"signed_in"`
		Restored  bool   `json:"restored"`
		SignedOut bool   `json:"signed_out"`
		InURL     bool   `json:"password_in_url"`
		Axe       int    `json:"accessibility"`
		External  int    `json:"external_requests"`
	}
	raw, _ = os.ReadFile(result)
	if json.Unmarshal(raw, &observed) != nil || runErr != nil || observed.Phase != "complete" || !observed.Choices || !observed.Refused || !observed.NoRole ||
		!observed.SignedIn || !observed.Restored || !observed.SignedOut || observed.InURL || observed.Axe != 2 || observed.External != 0 {
		t.Fatalf("native directory sign-in proof failed at %q (%v), protected log %s", observed.Phase, runErr, filepath.Base(private))
	}

	// Exactly one browser session began, for ana, and sign-out ended it: the
	// refused password and carl's refusal opened nothing.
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

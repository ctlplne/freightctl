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
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/audit"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
)

// TestBulkRevokeNativeBrowserRevokesOnlyTheChosenAccounts serves the
// embedded UI from the real HTTPS API on real PostgreSQL and drives it with
// a real sandboxed Chromium-family browser: two of three accounts are
// revoked in one confirmed action and the signed-in manager cannot select
// itself. PostgreSQL must show exactly those two revoked.
func TestBulkRevokeNativeBrowserRevokesOnlyTheChosenAccounts(t *testing.T) {
	service, scope, _, _ := browserAPI(t, 10*time.Minute)
	ctx, cancel := context.WithTimeout(t.Context(), 150*time.Second)
	defer cancel()
	private, err := os.MkdirTemp("../../.private", "freightctl-browser-bulk-")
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
	if _, err = service.DB.ChangeAccount(ctx, scope, "bulk-manager", store.AccountCommand{Operation: "create", ID: secure.NewID(), CredentialHash: secure.Digest(token.Bytes),
		Policy: &store.AccountPolicy{Label: "Bulk manager", Root: "/", Permissions: []string{"admin", "accounts_manage", "read", "write", "list"}}}); err != nil {
		t.Fatal(err)
	}
	token.Close()
	ids := map[string]string{}
	for _, label := range []string{"Leaving One", "Leaving Two", "Staying"} {
		ids[label] = secure.NewID()
		if _, err = service.DB.ChangeAccount(ctx, scope, "bulk-"+ids[label][:8], store.AccountCommand{Operation: "create", ID: ids[label], CredentialHash: secure.Digest([]byte(label + secure.NewID())),
			Policy: &store.AccountPolicy{Label: label, Root: "/", Permissions: []string{"read", "list"}}}); err != nil {
			t.Fatal(err)
		}
	}
	expiryDate := time.Now().UTC().AddDate(0, 0, 30).Format("2006-01-02")
	config, result := filepath.Join(private, "config.json"), filepath.Join(private, "result.json")
	wire, _ := json.Marshal(map[string]any{"origin": server.URL, "certificate_der": base64.StdEncoding.EncodeToString(server.Certificate().Raw),
		"tenant": scope.Tenant, "partner": scope.Partner, "credential": credential, "result": result, "expiry_date": expiryDate})
	if err = os.WriteFile(config, wire, 0o600); err != nil {
		t.Fatal(err)
	}
	log, err := os.OpenFile(filepath.Join(private, "browser.log"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	child := exec.CommandContext(ctx, "node", "../../scripts/account-bulk-browser.mjs", config)
	child.Cancel = func() error { return child.Process.Signal(os.Interrupt) }
	child.WaitDelay = 5 * time.Second
	child.Stdout, child.Stderr = log, log
	runErr := child.Run()
	var observed struct {
		Phase    string `json:"phase"`
		Browser  string `json:"browser"`
		Node     string `json:"node"`
		Own      bool   `json:"own_unselectable"`
		Expiry   bool   `json:"expiry_set"`
		Searched bool   `json:"searched"`
		Granted  bool   `json:"permission_changed"`
		Revoked  int    `json:"revoked"`
		Axe      int    `json:"accessibility"`
		External int    `json:"external_requests"`
	}
	raw, _ := os.ReadFile(result)
	if json.Unmarshal(raw, &observed) != nil || runErr != nil || observed.Phase != "complete" || !observed.Own || !observed.Expiry || !observed.Searched || !observed.Granted || observed.Revoked != 2 || observed.Axe != 2 || observed.External != 0 {
		t.Fatalf("native bulk revoke proof failed at %q (%v), protected log %s", observed.Phase, runErr, filepath.Base(private))
	}
	tx, err := service.DB.Begin(ctx, scope)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Tx.Rollback(ctx)
	for label, want := range map[string]bool{"Leaving One": true, "Leaving Two": true, "Staying": false} {
		var revoked bool
		if err = tx.Tx.QueryRow(ctx, `SELECT revoked_at IS NOT NULL FROM credentials WHERE actor_id=$1`, ids[label]).Scan(&revoked); err != nil || revoked != want {
			t.Fatalf("%s revoked=%v, want %v: %v", label, revoked, want, err)
		}
	}
	var expires time.Time
	if err = tx.Tx.QueryRow(ctx, `SELECT expires_at FROM credentials WHERE actor_id=$1`, ids["Staying"]).Scan(&expires); err != nil || expires.UTC().Format(time.RFC3339) != expiryDate+"T23:59:59Z" {
		t.Fatalf("the staying account's expiry %s, want the end of %s: %v", expires, expiryDate, err)
	}
	// Write was added to Staying and Leaving One, then removed from Staying;
	// Leaving Two, which never had it, got no update (only its revocation).
	for label, want := range map[string]struct {
		permissions string
		revision    int64
	}{"Staying": {"list,read", 4}, "Leaving One": {"list,read,write", 3}, "Leaving Two": {"list,read", 2}} {
		var permissions []string
		var revision int64
		if err = tx.Tx.QueryRow(ctx, `SELECT permissions, account_revision FROM credentials WHERE actor_id=$1`, ids[label]).Scan(&permissions, &revision); err != nil {
			t.Fatal(label, err)
		}
		slices.Sort(permissions)
		if strings.Join(permissions, ",") != want.permissions || revision != want.revision {
			t.Fatalf("%s has %v at revision %d, want %s at %d", label, permissions, revision, want.permissions, want.revision)
		}
	}
	t.Logf("sandboxed %s, Node %s: one account was given an expiry, write was added to two accounts and removed from two (one already without it, left untouched), and two of three accounts were revoked in one confirmed action and the signed-in manager could not select itself; %d axe check",
		observed.Browser, observed.Node, observed.Axe)
}

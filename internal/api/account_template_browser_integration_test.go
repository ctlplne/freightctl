//go:build integration && sharebrowser && (linux || darwin)

package api

import (
	"bytes"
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

// TestAccountTemplateNativeBrowserMakesAPersonWithTheirOwnFolder serves the
// embedded UI from the real HTTPS API on real PostgreSQL and drives it with
// a real sandboxed Chromium-family browser: an account manager creates a
// home-folder template and makes an account from it, and the new person
// signs in with the credential the browser made, lands in a folder of their
// own and uploads a file there. The database must agree.
func TestAccountTemplateNativeBrowserMakesAPersonWithTheirOwnFolder(t *testing.T) {
	service, scope, _, _ := browserAPI(t, 10*time.Minute)
	ctx, cancel := context.WithTimeout(t.Context(), 150*time.Second)
	defer cancel()
	private, err := os.MkdirTemp("../../.private", "freightctl-browser-template-")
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
	managerCredential := filepath.Join(private, "manager.credential")
	if err = secure.WriteToken(managerCredential); err != nil {
		t.Fatal(err)
	}
	secret, err := secure.ReadSecret(managerCredential, 64)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = service.DB.ChangeAccount(ctx, scope, "create-template-manager", store.AccountCommand{Operation: "create", ID: secure.NewID(), CredentialHash: secure.Digest(secret.Bytes),
		Policy: &store.AccountPolicy{Label: "template manager", Root: "/", Permissions: []string{"admin", "accounts_manage", "read", "write", "list"}}}); err != nil {
		t.Fatal(err)
	}
	secret.Close()
	if _, err = service.PathCommand(ctx, scope, "template-mkdir-partners", store.PathCommand{Operation: "mkdir", Path: "/partners"}); err != nil {
		t.Fatal(err)
	}
	groupID := secure.NewID()
	if _, err = service.DB.ChangeAccountGroup(ctx, scope, store.AccountGroupCommand{Operation: "create", ID: groupID, Group: &store.AccountGroupInput{Label: "Partners", Members: []string{}}}); err != nil {
		t.Fatal(err)
	}
	content := []byte("invoice,amount\nD-1,99.00\n")
	upload := filepath.Join(private, "first-invoice.csv")
	if err = os.WriteFile(upload, content, 0o600); err != nil {
		t.Fatal(err)
	}
	config, result := filepath.Join(private, "config.json"), filepath.Join(private, "result.json")
	wire, _ := json.Marshal(map[string]any{"origin": server.URL, "certificate_der": base64.StdEncoding.EncodeToString(server.Certificate().Raw),
		"tenant": scope.Tenant, "partner": scope.Partner, "manager_credential": managerCredential, "new_credential": filepath.Join(private, "dana.credential"),
		"upload": upload, "result": result})
	if err = os.WriteFile(config, wire, 0o600); err != nil {
		t.Fatal(err)
	}
	log, err := os.OpenFile(filepath.Join(private, "browser.log"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	child := exec.CommandContext(ctx, "node", "../../scripts/account-template-browser.mjs", config)
	child.Cancel = func() error { return child.Process.Signal(os.Interrupt) }
	child.WaitDelay = 5 * time.Second
	child.Stdout, child.Stderr = log, log
	runErr := child.Run()
	var observed struct {
		Phase    string `json:"phase"`
		Browser  string `json:"browser"`
		Node     string `json:"node"`
		Account  string `json:"account_id"`
		Home     string `json:"home_folder"`
		Uploaded bool   `json:"uploaded"`
		Axe      int    `json:"accessibility"`
		External int    `json:"external_requests"`
	}
	raw, _ := os.ReadFile(result)
	if json.Unmarshal(raw, &observed) != nil || runErr != nil || observed.Phase != "complete" || !observed.Uploaded || observed.Home != "/partners/dana-supplier-eu" ||
		observed.Axe != 2 || observed.External != 0 {
		t.Fatalf("native account template proof failed at %q (%v), protected log %s", observed.Phase, runErr, filepath.Base(private))
	}
	saved, err := secure.ReadSecret(filepath.Join(private, "dana.credential"), 64)
	if err != nil {
		t.Fatal(err)
	}
	digest := secure.Digest(saved.Bytes)
	saved.Close()
	tx, err := service.DB.Begin(ctx, scope)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Tx.Rollback(ctx)
	var id, root, label, sha string
	var expires time.Time
	var permissions []string
	if err = tx.Tx.QueryRow(ctx, `SELECT actor_id::text,namespace_root,account_label,permissions,expires_at FROM credentials WHERE token_hash=$1`, digest).Scan(&id, &root, &label, &permissions, &expires); err != nil {
		t.Fatal("the saved credential is not an account", err)
	}
	if id != observed.Account || root != "/partners/dana-supplier-eu" || label != "Dana Supplier (EU)" || expires.Before(time.Now().Add(29*24*time.Hour)) || expires.After(time.Now().Add(31*24*time.Hour)) {
		t.Fatalf("account %s root %s label %s expires %s", id, root, label, expires)
	}
	var member bool
	if err = tx.Tx.QueryRow(ctx, `SELECT $1::uuid=ANY(members) FROM account_groups WHERE group_id=$2`, id, groupID).Scan(&member); err != nil || !member {
		t.Fatal("the account made from the template did not join its group", err)
	}
	entry, err := tx.Entry(ctx, "/partners/dana-supplier-eu")
	if err != nil || entry.Mode != 0o770 || entry.Kind != "dir" {
		t.Fatal("home folder", entry, err)
	}
	if err = tx.Tx.QueryRow(ctx, `SELECT f.sha256 FROM namespace_entries n JOIN files f ON (f.tenant_id,f.partner_id,f.file_id)=(n.tenant_id,n.partner_id,n.file_id)
		WHERE n.path='/partners/dana-supplier-eu/first-invoice.csv' AND NOT n.deleted`).Scan(&sha); err != nil || sha != secure.Digest(content) {
		t.Fatal("the new person's upload is not in their own folder", err)
	}
	if !bytes.Equal([]byte(sha), []byte(secure.Digest(content))) {
		t.Fatal("digest")
	}
	t.Logf("sandboxed %s, Node %s: a home-folder template naming a group made %s with its own folder %s and in the group; the person signed in with the browser-made credential and uploaded there; %d axe checks",
		observed.Browser, observed.Node, label, root, observed.Axe)
}

//go:build integration && sharebrowser && (linux || darwin)

package api

import (
	"archive/zip"
	"context"
	"encoding/base64"
	"encoding/csv"
	"encoding/json"
	"io"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/audit"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
)

// TestAccountImportNativeBrowserImportsAListOnce serves the embedded UI from
// the real HTTPS API on real PostgreSQL and drives it with a real sandboxed
// Chromium-family browser: a list with a folder clash is refused before
// anything is made, a clean list of three becomes three accounts whose
// credentials arrive as private files in one ZIP saved before creation, and
// the same list again makes nothing new. Every credential in the first ZIP
// must sign in as exactly its account; none in the second may.
func TestAccountImportNativeBrowserImportsAListOnce(t *testing.T) {
	service, scope, _, _ := browserAPI(t, 10*time.Minute)
	ctx, cancel := context.WithTimeout(t.Context(), 150*time.Second)
	defer cancel()
	private, err := os.MkdirTemp("../../.private", "freightctl-browser-import-")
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
	manager := store.Scope{Tenant: scope.Tenant, Partner: scope.Partner, TokenHash: secure.Digest(secret.Bytes)}
	if _, err = service.DB.ChangeAccount(ctx, scope, "import-manager", store.AccountCommand{Operation: "create", ID: secure.NewID(), CredentialHash: manager.TokenHash,
		Policy: &store.AccountPolicy{Label: "import manager", Root: "/", Permissions: []string{"admin", "accounts_manage", "read", "write", "list"}}}); err != nil {
		t.Fatal(err)
	}
	secret.Close()
	if _, err = service.PathCommand(ctx, scope, "import-mkdir-partners", store.PathCommand{Operation: "mkdir", Path: "/partners"}); err != nil {
		t.Fatal(err)
	}
	days, templateID := 30, secure.NewID()
	if _, err = service.DB.ChangeAccountTemplate(ctx, manager, store.AccountTemplateCommand{Operation: "create", ID: templateID, Template: &store.AccountTemplateInput{
		Label: "Supplier", Root: "/partners", HomeFolders: true, Permissions: []string{"list", "read", "write"}, LifetimeDays: &days}}); err != nil {
		t.Fatal(err)
	}
	config, result := filepath.Join(private, "config.json"), filepath.Join(private, "result.json")
	first, second := filepath.Join(private, "first.zip"), filepath.Join(private, "second.zip")
	wire, _ := json.Marshal(map[string]any{"origin": server.URL, "certificate_der": base64.StdEncoding.EncodeToString(server.Certificate().Raw),
		"tenant": scope.Tenant, "partner": scope.Partner, "manager_credential": managerCredential, "first_zip": first, "second_zip": second, "result": result})
	if err = os.WriteFile(config, wire, 0o600); err != nil {
		t.Fatal(err)
	}
	log, err := os.OpenFile(filepath.Join(private, "browser.log"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	child := exec.CommandContext(ctx, "node", "../../scripts/account-import-browser.mjs", config)
	child.Cancel = func() error { return child.Process.Signal(os.Interrupt) }
	child.WaitDelay = 5 * time.Second
	child.Stdout, child.Stderr = log, log
	runErr := child.Run()
	var observed struct {
		Phase    string `json:"phase"`
		Browser  string `json:"browser"`
		Node     string `json:"node"`
		Created  int    `json:"created"`
		Earlier  int    `json:"earlier"`
		Axe      int    `json:"accessibility"`
		External int    `json:"external_requests"`
	}
	raw, _ := os.ReadFile(result)
	if json.Unmarshal(raw, &observed) != nil || runErr != nil || observed.Phase != "complete" || observed.Created != 3 || observed.Earlier != 3 || observed.Axe != 2 || observed.External != 0 {
		t.Fatalf("native account import proof failed at %q (%v), protected log %s", observed.Phase, runErr, filepath.Base(private))
	}
	want := map[string]string{"Dana Supplier, EU": "/partners/dana-supplier-eu", "Acme Logistics": "/partners/acme-logistics", "Nora New": "/partners/nora-new"}
	tx, err := service.DB.Begin(ctx, scope)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Tx.Rollback(ctx)
	credentials := func(path string) map[string]string {
		t.Helper()
		z, err := zip.OpenReader(path)
		if err != nil {
			t.Fatal(err)
		}
		defer z.Close()
		out, listed := map[string]string{}, map[string]string{}
		tokenName := regexp.MustCompile(`^freightctl-([0-9a-f-]{36})\.token$`)
		for _, f := range z.File {
			if f.Mode().Perm() != 0o600 || f.Method != zip.Store {
				t.Fatalf("%s: mode %v method %d", f.Name, f.Mode(), f.Method)
			}
			r, err := f.Open()
			if err != nil {
				t.Fatal(err)
			}
			body, err := io.ReadAll(io.LimitReader(r, 64<<10))
			r.Close()
			if err != nil {
				t.Fatal(err)
			}
			if f.Name == "accounts.csv" {
				records, err := csv.NewReader(strings.NewReader(string(body))).ReadAll()
				if err != nil || len(records) != 4 || strings.Join(records[0], ",") != "row,label,account_id,folder,credential_file" {
					t.Fatal("accounts.csv", err, records)
				}
				for _, r := range records[1:] {
					if r[2] != store.ImportAccountID(scope.Tenant, scope.Partner, templateID, r[1]) || r[3] != want[r[1]] || r[4] != "freightctl-"+r[2]+".token" {
						t.Fatal("accounts.csv row", r)
					}
					listed[r[2]] = r[1]
				}
				continue
			}
			m := tokenName.FindStringSubmatch(f.Name)
			if m == nil || !regexp.MustCompile(`^[0-9a-f]{64}$`).Match(body) {
				t.Fatal("unexpected entry", f.Name)
			}
			out[m[1]] = secure.Digest(body)
		}
		if len(out) != 3 || len(listed) != 3 {
			t.Fatalf("%d credentials, %d listed", len(out), len(listed))
		}
		for id := range out {
			if _, ok := listed[id]; !ok {
				t.Fatal("a credential file is missing from accounts.csv", id)
			}
		}
		return out
	}
	for id, digest := range credentials(first) {
		var actor, root, label string
		var expires time.Time
		if err = tx.Tx.QueryRow(ctx, `SELECT actor_id::text,namespace_root,account_label,expires_at FROM credentials WHERE token_hash=$1`, digest).Scan(&actor, &root, &label, &expires); err != nil {
			t.Fatal("a first-import credential is not an account", err)
		}
		if actor != id || root != want[label] || expires.Before(time.Now().Add(29*24*time.Hour)) || expires.After(time.Now().Add(31*24*time.Hour)) {
			t.Fatalf("account %s root %s label %s expires %s", actor, root, label, expires)
		}
	}
	for _, digest := range credentials(second) {
		var n int
		if err = tx.Tx.QueryRow(ctx, `SELECT count(*) FROM credentials WHERE token_hash=$1`, digest).Scan(&n); err != nil || n != 0 {
			t.Fatal("a credential from the repeated list signs in", n, err)
		}
	}
	var accounts int
	if err = tx.Tx.QueryRow(ctx, `SELECT count(*) FROM credentials WHERE account_label = ANY($1)`, []string{"Dana Supplier, EU", "Acme Logistics", "Nora New"}).Scan(&accounts); err != nil || accounts != 3 {
		t.Fatal("the list made duplicates", accounts, err)
	}
	t.Logf("sandboxed %s, Node %s: a folder clash was refused before anything was made; three people became accounts with their own folders and private credential files in one ZIP; the same list again made nothing new; %d axe checks",
		observed.Browser, observed.Node, observed.Axe)
}

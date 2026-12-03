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
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/audit"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
)

// TestGuestNativeBrowserDelegatesInvitesRedeemsAndRevokes serves the
// embedded UI from the real HTTPS API on real PostgreSQL and drives it with a
// real sandboxed Chromium-family browser as three people in separate
// profiles: an account manager, a regular inviter and an outside guest who
// starts with nothing but an invitation link and a passcode.
func TestGuestNativeBrowserDelegatesInvitesRedeemsAndRevokes(t *testing.T) {
	service, scope, _, _ := browserAPI(t, 10*time.Minute)
	ctx, cancel := context.WithTimeout(t.Context(), 150*time.Second)
	defer cancel()
	private, err := os.MkdirTemp("../../.private", "freightctl-browser-guest-")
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

	account := func(name string, permissions ...string) (string, string) {
		t.Helper()
		credential := filepath.Join(private, name+".credential")
		if err := secure.WriteToken(credential); err != nil {
			t.Fatal(err)
		}
		secret, err := secure.ReadSecret(credential, 64)
		if err != nil {
			t.Fatal(err)
		}
		command := store.AccountCommand{Operation: "create", ID: secure.NewID(), CredentialHash: secure.Digest(secret.Bytes), Policy: &store.AccountPolicy{Label: "browser " + name, Root: "/", Permissions: permissions}}
		secret.Close()
		if _, err = service.DB.ChangeAccount(ctx, scope, "create-browser-"+name, command); err != nil {
			t.Fatal(err)
		}
		return command.ID, credential
	}
	_, managerCredential := account("manager", "admin", "accounts_manage", "read", "list")
	inviterID, inviterCredential := account("inviter", "read", "write", "list")
	// Directory modes still apply to guests: the shared folder is group
	// writable, as it must be for a guest with write to add files there.
	shared := uint32(0o770)
	for _, dir := range []string{"/clients", "/clients/acme", "/internal"} {
		command := store.PathCommand{Operation: "mkdir", Path: dir}
		if dir == "/clients/acme" {
			command.Mode = &shared
		}
		if _, err = service.PathCommand(ctx, scope, "browser-guest-mkdir"+strings.ReplaceAll(dir, "/", "-"), command); err != nil {
			t.Fatal(err)
		}
	}
	type file struct {
		SHA256 string `json:"sha256"`
		Size   int64  `json:"size"`
		Name   string `json:"name"`
	}
	var statement file
	for _, path := range []string{"/clients/acme/statement.csv", "/internal/payroll.csv"} {
		content := make([]byte, 1<<20+33)
		secure.FillRandom(content)
		key := "browser-guest-file" + strings.ReplaceAll(path, "/", "-")
		stored, _, err := service.Accept(ctx, scope, key, int64(len(content)), secure.Digest(content), bytes.NewReader(content))
		if err != nil {
			t.Fatal(err)
		}
		if _, err = service.PathCommand(ctx, scope, key+"-publish", store.PathCommand{Operation: "publish", Path: path, FileID: stored.ID}); err != nil {
			t.Fatal(err)
		}
		if statement.Name == "" {
			statement = file{SHA256: stored.SHA256, Size: stored.Size, Name: "statement.csv"}
		}
	}
	config, result := filepath.Join(private, "config.json"), filepath.Join(private, "result.json")
	wire, _ := json.Marshal(map[string]any{"origin": server.URL, "certificate_der": base64.StdEncoding.EncodeToString(server.Certificate().Raw),
		"tenant": scope.Tenant, "partner": scope.Partner, "manager_credential": managerCredential, "inviter_credential": inviterCredential,
		"inviter_id": inviterID, "private": private, "guest_credential": filepath.Join(private, "guest.credential"), "result": result,
		"file": statement, "outside_name": "payroll.csv"})
	if err = os.WriteFile(config, wire, 0o600); err != nil {
		t.Fatal(err)
	}
	log, err := os.OpenFile(filepath.Join(private, "browser.log"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	child := exec.CommandContext(ctx, "node", "../../scripts/guest-browser.mjs", config)
	child.Cancel = func() error { return child.Process.Signal(os.Interrupt) }
	child.WaitDelay = 5 * time.Second
	child.Stdout, child.Stderr = log, log
	runErr := child.Run()
	var observed struct {
		Phase     string   `json:"phase"`
		Browser   string   `json:"browser"`
		Node      string   `json:"node"`
		Guest     string   `json:"guest_id_prefix"`
		Downloads int      `json:"downloads"`
		Refusals  []string `json:"refusals"`
		Scrubbed  bool     `json:"secret_left_address_bar"`
		Saved     bool     `json:"credential_saved"`
		Confined  bool     `json:"confined"`
		SignedOut bool     `json:"revoked_signed_out"`
		Axe       int      `json:"accessibility"`
		External  int      `json:"external_requests"`
	}
	raw, _ := os.ReadFile(result)
	decodeErr := json.Unmarshal(raw, &observed)
	if runErr != nil || len(raw) > 4096 || decodeErr != nil || observed.Phase != "complete" || observed.Browser == "" || observed.Downloads != 1 ||
		!observed.Scrubbed || !observed.Saved || !observed.Confined || !observed.SignedOut || observed.Axe != 6 || observed.External != 0 || len(observed.Refusals) != 2 {
		t.Fatalf("native guest browser proof failed at %q (%v), protected log %s", observed.Phase, runErr, filepath.Base(private))
	}
	// The database saw exactly what the screens claimed, and the credential
	// the browser saved is the one the database issued and then revoked.
	saved, err := secure.ReadSecret(filepath.Join(private, "guest.credential"), 65)
	if err != nil {
		t.Fatal(err)
	}
	digest := secure.Digest(bytes.TrimSuffix(saved.Bytes, []byte("\n")))
	saved.Close()
	// Read through the non-owner runtime role under the tenant's own
	// administrator scope, so row-level security applies to the check too.
	tx, err := service.DB.Begin(ctx, scope)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Tx.Rollback(ctx)
	admin := tx.Tx
	var guestID string
	var journal []string
	if err = admin.QueryRow(ctx, `SELECT g.guest_id::text,array_agg(c.operation ORDER BY c.revision) FROM guest_accounts g JOIN guest_credentials c USING(tenant_id,partner_id,guest_id)
		WHERE g.state='revoked' GROUP BY g.guest_id`).Scan(&guestID, &journal); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(guestID, observed.Guest) || strings.Join(journal, ",") != "issue,revoke" {
		t.Fatalf("guest %s journal %v", guestID, journal)
	}
	var issued string
	if err = admin.QueryRow(ctx, `SELECT credential_hash FROM guest_credentials WHERE guest_id=$1 AND operation='issue'`, guestID).Scan(&issued); err != nil || issued != digest {
		t.Fatalf("the saved credential is not the issued one: %v", err)
	}
	var kinds []string
	rows, err := admin.Query(ctx, `SELECT kind||':'||(payload->>'operation') FROM events WHERE kind LIKE 'Guest%' ORDER BY happened_at,event_id`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var k string
		if err = rows.Scan(&k); err != nil {
			t.Fatal(err)
		}
		kinds = append(kinds, k)
	}
	rows.Close()
	want := "GuestDelegationChanged:grant,GuestAccountChanged:invite,GuestInvitationChanged:issue,GuestInvitationChanged:fail,GuestInvitationChanged:redeem,GuestAccountChanged:revoke"
	if strings.Join(kinds, ",") != want {
		t.Fatalf("guest event history %v, want %s", kinds, want)
	}
	t.Logf("sandboxed %s, Node %s: manager delegated, inviter invited, guest redeemed after a wrong passcode, saved its credential, signed in, saw only its folder, downloaded %d verified bytes; inviter revoked and the guest's browser lost access; %d axe checks", observed.Browser, observed.Node, statement.Size, observed.Axe)
}

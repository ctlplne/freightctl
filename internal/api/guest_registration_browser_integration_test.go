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

// TestGuestRegistrationNativeBrowserPublishesAsksApprovesAndDeclines serves
// the embedded UI from the real HTTPS API on real PostgreSQL and drives it
// with a real sandboxed Chromium-family browser as an inviter, two strangers
// who start with nothing but a sign-up link, an account manager and a
// latecomer. The database history must match what the screens showed.
func TestGuestRegistrationNativeBrowserPublishesAsksApprovesAndDeclines(t *testing.T) {
	service, scope, _, _ := browserAPI(t, 10*time.Minute)
	ctx, cancel := context.WithTimeout(t.Context(), 180*time.Second)
	defer cancel()
	private, err := os.MkdirTemp("../../.private", "freightctl-browser-signup-")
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
		if _, err = service.DB.ChangeAccount(ctx, scope, "create-signup-browser-"+name, command); err != nil {
			t.Fatal(err)
		}
		return command.ID, credential
	}
	_, managerCredential := account("manager", "admin", "accounts_manage", "read", "list")
	inviterID, inviterCredential := account("inviter", "read", "write", "list")
	shared := uint32(0o770)
	for _, dir := range []string{"/suppliers", "/suppliers/inbound", "/internal"} {
		command := store.PathCommand{Operation: "mkdir", Path: dir}
		if dir == "/suppliers/inbound" {
			command.Mode = &shared
		}
		if _, err = service.PathCommand(ctx, scope, "signup-browser-mkdir"+strings.ReplaceAll(dir, "/", "-"), command); err != nil {
			t.Fatal(err)
		}
	}
	type file struct {
		SHA256 string `json:"sha256"`
		Size   int64  `json:"size"`
		Name   string `json:"name"`
	}
	var welcome file
	for _, path := range []string{"/suppliers/inbound/welcome.pdf", "/internal/payroll.csv"} {
		content := make([]byte, 1<<20+33)
		secure.FillRandom(content)
		key := "signup-browser-file" + strings.ReplaceAll(path, "/", "-")
		stored, _, err := service.Accept(ctx, scope, key, int64(len(content)), secure.Digest(content), bytes.NewReader(content))
		if err != nil {
			t.Fatal(err)
		}
		if _, err = service.PathCommand(ctx, scope, key+"-publish", store.PathCommand{Operation: "publish", Path: path, FileID: stored.ID}); err != nil {
			t.Fatal(err)
		}
		if welcome.Name == "" {
			welcome = file{SHA256: stored.SHA256, Size: stored.Size, Name: "welcome.pdf"}
		}
	}
	if _, err = service.DB.SetGuestDelegation(ctx, scope, "signup-browser-delegate", store.GuestDelegationInput{InviterID: inviterID, Folders: []string{"/suppliers/inbound"},
		Permissions: []string{"list", "read", "write"}, MaxDays: 7, MaxGuests: 5}); err != nil {
		t.Fatal(err)
	}
	config, result := filepath.Join(private, "config.json"), filepath.Join(private, "result.json")
	wire, _ := json.Marshal(map[string]any{"origin": server.URL, "certificate_der": base64.StdEncoding.EncodeToString(server.Certificate().Raw),
		"tenant": scope.Tenant, "partner": scope.Partner, "manager_credential": managerCredential, "inviter_credential": inviterCredential,
		"private": private, "guest_credential": filepath.Join(private, "guest.credential"), "result": result, "file": welcome, "outside_name": "payroll.csv"})
	if err = os.WriteFile(config, wire, 0o600); err != nil {
		t.Fatal(err)
	}
	log, err := os.OpenFile(filepath.Join(private, "browser.log"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	child := exec.CommandContext(ctx, "node", "../../scripts/guest-registration-browser.mjs", config)
	child.Cancel = func() error { return child.Process.Signal(os.Interrupt) }
	child.WaitDelay = 5 * time.Second
	child.Stdout, child.Stderr = log, log
	runErr := child.Run()
	var observed struct {
		Phase     string   `json:"phase"`
		Browser   string   `json:"browser"`
		Node      string   `json:"node"`
		Form      string   `json:"form_id_prefix"`
		Request   string   `json:"request_id_prefix"`
		Guest     string   `json:"guest_id_prefix"`
		Downloads int      `json:"downloads"`
		Refusals  []string `json:"refusals"`
		Scrubbed  int      `json:"secrets_left_address_bar"`
		Saved     bool     `json:"credential_saved"`
		Confined  bool     `json:"confined"`
		Declined  bool     `json:"declined_seen"`
		Axe       int      `json:"accessibility"`
		External  int      `json:"external_requests"`
	}
	raw, _ := os.ReadFile(result)
	decodeErr := json.Unmarshal(raw, &observed)
	if runErr != nil || len(raw) > 4096 || decodeErr != nil || observed.Phase != "complete" || observed.Browser == "" || observed.Downloads != 1 || observed.Scrubbed != 6 ||
		!observed.Saved || !observed.Confined || !observed.Declined || observed.Axe != 10 || observed.External != 0 || strings.Join(observed.Refusals, ",") != "invitation_passcode_rejected,registration_form_closed" {
		t.Fatalf("native guest sign-up browser proof failed at %q (%v), protected log %s", observed.Phase, runErr, filepath.Base(private))
	}
	// The database saw exactly what the screens claimed: one form, Dana's
	// approved request bound to the guest whose saved credential is the one
	// issued, and Eve's declined request with no guest. Read through the
	// non-owner runtime role under the tenant administrator's own scope, so
	// row-level security applies to the check too.
	saved, err := secure.ReadSecret(filepath.Join(private, "guest.credential"), 65)
	if err != nil {
		t.Fatal(err)
	}
	digest := secure.Digest(bytes.TrimSuffix(saved.Bytes, []byte("\n")))
	saved.Close()
	tx, err := service.DB.Begin(ctx, scope)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Tx.Rollback(ctx)
	var form, formState string
	var requests int
	if err = tx.Tx.QueryRow(ctx, `SELECT form_id::text,state,requests FROM guest_registration_forms`).Scan(&form, &formState, &requests); err != nil ||
		!strings.HasPrefix(form, observed.Form) || formState != "closed" || requests != 2 {
		t.Fatalf("form %s %s %d: %v", form, formState, requests, err)
	}
	var request, guest, issued, invitationSecret, claim string
	if err = tx.Tx.QueryRow(ctx, `SELECT r.request_id::text,r.guest_id::text,c.credential_hash,i.secret_hash,r.claim_hash FROM guest_registration_requests r
		JOIN guest_credentials c ON (c.tenant_id,c.partner_id,c.guest_id,c.operation)=(r.tenant_id,r.partner_id,r.guest_id,'issue')
		JOIN guest_invitations i ON (i.tenant_id,i.partner_id,i.invitation_id)=(r.tenant_id,r.partner_id,r.invitation_id)
		WHERE r.state='approved' AND r.name='Dana Supplier' AND r.email='dana@supplier.example'`).Scan(&request, &guest, &issued, &invitationSecret, &claim); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(request, observed.Request) || !strings.HasPrefix(guest, observed.Guest) || issued != digest || invitationSecret != claim {
		t.Fatalf("approved request %s guest %s: the saved credential or the claim binding does not match", request, guest)
	}
	var declined int
	if err = tx.Tx.QueryRow(ctx, `SELECT count(*) FROM guest_registration_requests WHERE state='declined' AND name='Eve Unknown' AND guest_id IS NULL`).Scan(&declined); err != nil || declined != 1 {
		t.Fatalf("declined requests %d: %v", declined, err)
	}
	var kinds []string
	rows, err := tx.Tx.Query(ctx, `SELECT kind||':'||(payload->>'operation') FROM events WHERE kind LIKE 'Guest%' ORDER BY happened_at,event_id`)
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
	want := "GuestDelegationChanged:grant,GuestRegistrationFormChanged:publish,GuestRegistrationRequestChanged:submit,GuestAccountChanged:invite,GuestInvitationChanged:issue," +
		"GuestRegistrationRequestChanged:approve,GuestInvitationChanged:fail,GuestInvitationChanged:redeem,GuestRegistrationRequestChanged:submit," +
		"GuestRegistrationRequestChanged:decline,GuestRegistrationFormChanged:close"
	if strings.Join(kinds, ",") != want {
		t.Fatalf("guest sign-up event history %v, want %s", kinds, want)
	}
	t.Logf("sandboxed %s, Node %s: inviter published a sign-up form; Dana asked with only its link, was approved, collected her credential after a wrong passcode and downloaded %d verified bytes from only the form's folder; an account manager declined Eve; the closed form refused a latecomer; %d secret links left the address bar; %d axe checks",
		observed.Browser, observed.Node, welcome.Size, observed.Scrubbed, observed.Axe)
}

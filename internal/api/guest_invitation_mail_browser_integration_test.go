//go:build integration && sharebrowser && securemailpeer && (linux || darwin)

package api

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/audit"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/notify"
	"github.com/ctlplne/freightctl/internal/store"
)

// TestGuestInvitationMailNativeBrowser: in a real browser an inviter has
// freightctl email a guest invitation from the Guests form (only the
// configured domain is offered). The guest opens the link from the spooled
// email in a fresh browser, types the passcode the inviter passes on
// separately, saves the credential file and signs in with it. Before that
// acceptance, the inviter attempts to replace a lost link for the same
// pending guest. The relay keeps that email but loses its reply: the browser
// shows the failure, the guest stays pending and that link is withdrawn.
// The inviter retries, the guest accepts the third email, and the first
// and unconfirmed links are refused. The inviter then recovers the active
// guest with a fourth emailed invitation; the new credential signs in and
// the old one is refused.
func TestGuestInvitationMailNativeBrowser(t *testing.T) {
	service, scope, _, _ := browserAPI(t, 10*time.Minute)
	ctx, cancel := context.WithTimeout(t.Context(), 150*time.Second)
	defer cancel()
	private, err := os.MkdirTemp("../../.private", "freightctl-browser-guest-mail-")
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
	if err = os.Mkdir(filepath.Join(private, "relay"), 0o700); err != nil {
		t.Fatal(err)
	}
	relay := startSecureRelay(t, filepath.Join(private, "relay"))
	caRef := filepath.Join(private, "relay-ca.pem")
	if err = os.WriteFile(caRef, relay.caPEM, 0o644); err != nil {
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
	var handler http.Handler = http.NotFoundHandler()
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { handler.ServeHTTP(w, r) }))
	server.TLS = tlsConfig
	server.Config.ReadHeaderTimeout = 5 * time.Second
	server.StartTLS()
	defer server.Close()
	lm := &notify.LinkMail{SchemaVersion: 1, LinkBase: server.URL, RecipientDomains: []string{"partner.example"},
		Relay: store.NotificationMail{Address: relay.address, ServerName: "relay.corp.example", CAReference: caRef, CASHA256: secure.Digest(relay.caPEM), From: "links@corp.example"}}
	if !lm.Valid() {
		t.Fatal("link mail fixture is invalid")
	}
	handler = NewWithOptions(service, &audit.Service{DB: service.DB}, Options{BrowserSessionLifetime: 10 * time.Minute, LinkMail: lm})

	if _, err = service.PathCommand(ctx, scope, "mkdir-clients", store.PathCommand{Operation: "mkdir", Path: "/clients"}); err != nil {
		t.Fatal(err)
	}
	credential := filepath.Join(private, "inviter.credential")
	if err = secure.WriteToken(credential); err != nil {
		t.Fatal(err)
	}
	secret, err := secure.ReadSecret(credential, 64)
	if err != nil {
		t.Fatal(err)
	}
	inviter := store.AccountCommand{Operation: "create", ID: secure.NewID(), CredentialHash: secure.Digest(secret.Bytes), Policy: &store.AccountPolicy{Label: "mail inviter", Root: "/",
		Permissions: []string{"read", "write", "list"}}}
	secret.Close()
	if _, err = service.DB.ChangeAccount(ctx, scope, "create-mail-inviter", inviter); err != nil {
		t.Fatal(err)
	}
	if _, err = service.DB.SetGuestDelegation(ctx, scope, "mail-delegation", store.GuestDelegationInput{InviterID: inviter.ID, Folders: []string{"/clients"}, Permissions: []string{"read", "list"}, MaxDays: 7, MaxGuests: 5}); err != nil {
		t.Fatal(err)
	}
	config, result := filepath.Join(private, "config.json"), filepath.Join(private, "result.json")
	wire, _ := json.Marshal(map[string]any{"origin": server.URL, "certificate_der": base64.StdEncoding.EncodeToString(server.Certificate().Raw),
		"tenant": scope.Tenant, "partner": scope.Partner, "credential": credential, "guest_credential": filepath.Join(private, "guest.credential"), "guest_credential_2": filepath.Join(private, "guest-recovered.credential"),
		"spool": filepath.Join(private, "relay", "spool"), "result": result,
		"fail_mail_arm": filepath.Join(private, "fail-mail-arm"), "fail_mail_ready": filepath.Join(private, "fail-mail-ready")})
	if err = os.WriteFile(config, wire, 0o600); err != nil {
		t.Fatal(err)
	}
	log, err := os.OpenFile(filepath.Join(private, "browser.log"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	child := exec.CommandContext(ctx, "node", "../../scripts/guest-mail-browser.mjs", config)
	child.Cancel = func() error { return child.Process.Signal(os.Interrupt) }
	child.WaitDelay = 5 * time.Second
	child.Stdout, child.Stderr = log, log
	armDone := make(chan error, 1)
	go func() {
		arm := filepath.Join(private, "fail-mail-arm")
		ready := filepath.Join(private, "fail-mail-ready")
		ticker := time.NewTicker(25 * time.Millisecond)
		defer ticker.Stop()
		for {
			if _, err := os.Stat(arm); err == nil {
				relay.loseAt.Store(1)
				armDone <- os.WriteFile(ready, []byte("armed\n"), 0o600)
				return
			} else if !errors.Is(err, os.ErrNotExist) {
				armDone <- err
				return
			}
			select {
			case <-ctx.Done():
				armDone <- ctx.Err()
				return
			case <-ticker.C:
			}
		}
	}()
	runErr := child.Run()
	var observed struct {
		Phase    string `json:"phase"`
		Offered  bool   `json:"offered"`
		Outside  bool   `json:"outside_refused"`
		Mailed   bool   `json:"mailed"`
		Passcode bool   `json:"passcode_in_email"`
		Redeemed bool   `json:"redeemed"`
		SignedIn bool   `json:"signed_in"`
		// Recover is not offered before the guest accepted; the emailed
		// recovery is sent and accepted, and the old credential refused.
		RecoverHidden       bool `json:"recover_hidden_while_invited"`
		ReinviteOffered     bool `json:"reinvite_offered"`
		Reinvited           bool `json:"reinvited"`
		FailedMailKeptGuest bool `json:"failed_mail_kept_guest"`
		FailedLinkRefused   bool `json:"failed_link_refused"`
		OldLinkRefused      bool `json:"old_link_refused"`
		RecoveryMailed      bool `json:"recovery_mailed"`
		Recovered           bool `json:"recovered"`
		OldRefused          bool `json:"old_credential_refused"`
		Axe                 int  `json:"accessibility"`
		External            int  `json:"external_requests"`
	}
	raw, _ := os.ReadFile(result)
	if json.Unmarshal(raw, &observed) != nil || runErr != nil || observed.Phase != "complete" || !observed.Offered || !observed.Outside || !observed.Mailed ||
		observed.Passcode || !observed.ReinviteOffered || !observed.Reinvited || !observed.FailedMailKeptGuest || !observed.FailedLinkRefused || !observed.OldLinkRefused || !observed.Redeemed || !observed.SignedIn || !observed.RecoverHidden || !observed.RecoveryMailed || !observed.Recovered || !observed.OldRefused ||
		observed.Axe != 4 || observed.External != 0 {
		t.Fatalf("native invitation mail proof failed at %q (%v), protected log %s", observed.Phase, runErr, filepath.Base(private))
	}
	if err := <-armDone; err != nil || relay.lost.Load() != 1 {
		t.Fatalf("relay reply loss was not armed and observed: %v, lost %d", err, relay.lost.Load())
	}
	if messages := relay.messages(t); len(messages) != 4 || messages[0].to[0] != "ana@partner.example" || messages[1].to[0] != "ana@partner.example" || messages[2].to[0] != "ana@partner.example" || messages[3].to[0] != "ana@partner.example" {
		t.Fatalf("the relay kept %d messages", len(messages))
	}
}

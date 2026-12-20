//go:build integration && sharebrowser && securemailpeer && (linux || darwin)

package api

import (
	"context"
	"encoding/base64"
	"encoding/json"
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

// TestSignUpMailNativeBrowser: in a real browser an inviter approves a
// sign-up request with "Approve and email the passcode", offered only for a
// request at a domain this server may email. The passcode reaches the stock
// relay's spool without any link; Dana opens the request link she kept in a
// fresh browser, types the passcode from the email, saves her credential and
// signs in.
func TestSignUpMailNativeBrowser(t *testing.T) {
	service, scope, _, _ := browserAPI(t, 10*time.Minute)
	ctx, cancel := context.WithTimeout(t.Context(), 150*time.Second)
	defer cancel()
	private, err := os.MkdirTemp("../../.private", "freightctl-browser-signup-mail-")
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

	// The inviter: a regular account with a delegation for /suppliers and an
	// open sign-up form that already took two requests.
	inviterCredential := filepath.Join(private, "inviter.credential")
	if err = secure.WriteToken(inviterCredential); err != nil {
		t.Fatal(err)
	}
	token, err := secure.ReadSecret(inviterCredential, 64)
	if err != nil {
		t.Fatal(err)
	}
	inviterHash := secure.Digest(token.Bytes)
	token.Close()
	inviterID := secure.NewID()
	if _, err = service.DB.ChangeAccount(ctx, scope, "create-signup-mail-inviter", store.AccountCommand{Operation: "create", ID: inviterID, CredentialHash: inviterHash,
		Policy: &store.AccountPolicy{Label: "sign-up inviter", Root: "/", Permissions: []string{"read", "write", "list"}}}); err != nil {
		t.Fatal(err)
	}
	if _, err = service.PathCommand(ctx, scope, "signup-mail-suppliers", store.PathCommand{Operation: "mkdir", Path: "/suppliers"}); err != nil {
		t.Fatal(err)
	}
	if _, err = service.DB.SetGuestDelegation(ctx, scope, "signup-mail-delegation", store.GuestDelegationInput{InviterID: inviterID, Folders: []string{"/suppliers"},
		Permissions: []string{"read", "list", "write"}, MaxDays: 7, MaxGuests: 5}); err != nil {
		t.Fatal(err)
	}
	inviter := store.Scope{Tenant: scope.Tenant, Partner: scope.Partner, TokenHash: inviterHash}
	link, err := service.DB.PublishGuestRegistrationForm(ctx, inviter, "signup-mail-form", store.GuestRegistrationFormInput{Label: "Supplier uploads", Root: "/suppliers",
		Permissions: []string{"list", "write"}, GuestSeconds: 2 * 86400, ExpiresInSeconds: 3 * 86400, MaxRequests: 5})
	if err != nil {
		t.Fatal(err)
	}
	submit := func(key, name, email string) (string, string) {
		t.Helper()
		digest, _ := secure.ShareSecretDigest(link.Secret)
		formScope, err := service.DB.GuestRegistrationScope(ctx, scope.Tenant, scope.Partner, link.Form.ID, digest)
		if err != nil {
			t.Fatal(err)
		}
		tx, err := service.DB.Begin(ctx, formScope)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Tx.Rollback(ctx)
		receipt, claim, err := tx.SubmitGuestRegistration(ctx, link.Form.ID, key, store.GuestRegistrationInput{Name: name, Email: email}, store.MaxSignupProofBits)
		if err != nil {
			t.Fatal(err)
		}
		defer claim.Close()
		if err = tx.Tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		return receipt.RequestID, string(claim.Bytes)
	}
	dana, danaClaim := submit("dana", "Dana", "dana@partner.example")
	submit("eve", "Eve", "eve@elsewhere.example")

	config, result := filepath.Join(private, "config.json"), filepath.Join(private, "result.json")
	wire, _ := json.Marshal(map[string]any{"origin": server.URL, "certificate_der": base64.StdEncoding.EncodeToString(server.Certificate().Raw),
		"tenant": scope.Tenant, "partner": scope.Partner, "inviter_credential": inviterCredential, "spool": filepath.Join(private, "relay", "spool"),
		"dana_link": server.URL + "/#request=" + scope.Tenant + "/" + scope.Partner + "/" + dana + "/" + danaClaim, "dana_credential": filepath.Join(private, "dana.credential"),
		"result": result})
	if err = os.WriteFile(config, wire, 0o600); err != nil {
		t.Fatal(err)
	}
	log, err := os.OpenFile(filepath.Join(private, "browser.log"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	child := exec.CommandContext(ctx, "node", "../../scripts/signup-mail-browser.mjs", config)
	child.Cancel = func() error { return child.Process.Signal(os.Interrupt) }
	child.WaitDelay = 5 * time.Second
	child.Stdout, child.Stderr = log, log
	runErr := child.Run()
	var observed struct {
		Phase      string `json:"phase"`
		Offered    bool   `json:"offered"`
		Outside    bool   `json:"outside_not_offered"`
		Mailed     bool   `json:"mailed"`
		LinkInMail bool   `json:"link_in_email"`
		Redeemed   bool   `json:"redeemed"`
		SignedIn   bool   `json:"signed_in"`
		Axe        int    `json:"accessibility"`
		External   int    `json:"external_requests"`
	}
	raw, _ := os.ReadFile(result)
	if json.Unmarshal(raw, &observed) != nil || runErr != nil || observed.Phase != "complete" || !observed.Offered || !observed.Outside || !observed.Mailed ||
		observed.LinkInMail || !observed.Redeemed || !observed.SignedIn || observed.Axe != 2 || observed.External != 0 {
		t.Fatalf("native sign-up mail proof failed at %q (%v), protected log %s", observed.Phase, runErr, filepath.Base(private))
	}
	if messages := relay.messages(t); len(messages) != 1 || messages[0].to[0] != "dana@partner.example" {
		t.Fatalf("the relay kept %d messages", len(messages))
	}
}

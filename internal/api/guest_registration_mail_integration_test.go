//go:build integration && securemailpeer

package api

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/audit"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/notify"
	"github.com/ctlplne/freightctl/internal/store"
)

// TestGuestSignUpApprovalsMailedThroughAStockRelay: an inviter approves a
// sign-up request and has freightctl email its passcode, and only the
// passcode, to the address the person gave, through the operator's stock
// relay. The person redeems with the claim they kept and the passcode from
// the email. A server without link mail, or a request at an outside address,
// approves nothing; a replay mails nothing; a relay refusal revokes the new
// guest, so the approval opens nothing.
func TestGuestSignUpApprovalsMailedThroughAStockRelay(t *testing.T) {
	service, scope, _, plain := browserAPI(t, time.Minute)
	ctx := context.Background()
	relay := startSecureRelay(t, t.TempDir())
	private := t.TempDir()
	caRef := filepath.Join(private, "relay-ca.pem")
	if err := os.WriteFile(caRef, relay.caPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	lm := &notify.LinkMail{SchemaVersion: 1, LinkBase: "https://files.corp.example", RecipientDomains: []string{"partner.example"},
		Relay: store.NotificationMail{Address: relay.address, ServerName: "relay.corp.example", CAReference: caRef, CASHA256: secure.Digest(relay.caPEM), From: "links@corp.example"}}
	server := httptest.NewTLSServer(NewWithOptions(service, &audit.Service{DB: service.DB}, Options{BrowserSessionLifetime: time.Minute, LinkMail: lm}))
	t.Cleanup(server.Close)
	if _, err := service.PathCommand(ctx, scope, "mkdir-suppliers", store.PathCommand{Operation: "mkdir", Path: "/suppliers"}); err != nil {
		t.Fatal(err)
	}
	tokenPath := filepath.Join(private, "inviter")
	if err := secure.WriteToken(tokenPath); err != nil {
		t.Fatal(err)
	}
	token, err := secure.ReadSecret(tokenPath, 64)
	if err != nil {
		t.Fatal(err)
	}
	defer token.Close()
	inviterID := secure.NewID()
	if _, err = service.DB.ChangeAccount(ctx, scope, "create-signup-inviter", store.AccountCommand{Operation: "create", ID: inviterID, CredentialHash: secure.Digest(token.Bytes),
		Policy: &store.AccountPolicy{Label: "sign-up inviter", Root: "/", Permissions: []string{"read", "write", "list"}}}); err != nil {
		t.Fatal(err)
	}
	if _, err = service.DB.SetGuestDelegation(ctx, scope, "signup-delegation", store.GuestDelegationInput{InviterID: inviterID, Folders: []string{"/suppliers"},
		Permissions: []string{"read", "list", "write"}, MaxDays: 7, MaxGuests: 5}); err != nil {
		t.Fatal(err)
	}
	inviter := store.Scope{Tenant: scope.Tenant, Partner: scope.Partner, TokenHash: secure.Digest(token.Bytes)}
	link, err := service.DB.PublishGuestRegistrationForm(ctx, inviter, "publish-mailed-signups", store.GuestRegistrationFormInput{Label: "Supplier uploads", Root: "/suppliers",
		Permissions: []string{"list", "write"}, GuestSeconds: 2 * 86400, ExpiresInSeconds: 3 * 86400, MaxRequests: 5})
	if err != nil {
		t.Fatal(err)
	}
	// Requests arrive through the store here; the sign-up journeys prove the
	// public form and its proof of work.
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
	eve, _ := submit("eve", "Eve", "eve@elsewhere.example")
	nobody, _ := submit("nobody", "Nobody", "nobody@partner.example")
	base := "/v1/tenants/" + scope.Tenant + "/partners/" + scope.Partner
	bearer := func(key string) map[string]string {
		return map[string]string{"Authorization": "Bearer " + string(token.Bytes), "Content-Type": "application/json", "Idempotency-Key": key}
	}
	refusal := func(raw []byte) string {
		var e struct {
			Error string `json:"error"`
		}
		json.Unmarshal(raw, &e)
		return e.Error
	}
	approve := func(srv *httptest.Server, request, key string, want int) []byte {
		t.Helper()
		_, raw := exchangeAPIRequest(t, srv, "POST", base+"/guest-registration-requests/"+request+"/approve", nil, bearer(key), []byte(`{"invitation_expires_in_seconds":86400,"mail_passcode":true}`), want)
		return raw
	}

	if code := refusal(approve(plain, dana, "dana-no-mail", 409)); code != "registration_mail_unavailable" {
		t.Fatal(code)
	}
	if code := refusal(approve(server, eve, "eve-outside", 403)); code != "registration_mail_recipient_not_allowed" {
		t.Fatal(code)
	}
	var approval store.GuestRegistrationApproval
	if json.Unmarshal(approve(server, dana, "dana-mailed", 201), &approval) != nil || approval.Invitation.Mail == nil || approval.Invitation.Mail.State != "sent" ||
		approval.Invitation.Mail.Address != "dana@partner.example" || approval.Passcode == "" {
		t.Fatalf("mailed approval: %+v", approval)
	}
	messages := relay.messages(t)
	if len(messages) != 1 || messages[0].to[0] != "dana@partner.example" {
		t.Fatalf("the relay kept %d messages", len(messages))
	}
	msg, body := decodedMail(t, messages[0].raw)
	emailed := regexp.MustCompile(`Your passcode is: ([0-9A-HJKMNP-TV-Z]{5}-[0-9A-HJKMNP-TV-Z]{5})`).FindStringSubmatch(body)
	if emailed == nil || emailed[1] != approval.Passcode || !strings.Contains(body, "Supplier uploads") || strings.Contains(string(messages[0].raw), danaClaim) ||
		strings.Contains(body, "https://") || msg.Header.Get("Freightctl-Registration-Id") != dana {
		t.Fatalf("the email:\n%s", messages[0].raw)
	}
	var again store.GuestRegistrationApproval
	if json.Unmarshal(approve(server, dana, "dana-mailed", 200), &again) != nil || !again.Replayed || again.Passcode != "" || len(relay.messages(t)) != 1 {
		t.Fatalf("replay: %+v", again)
	}
	// Dana redeems with the claim she kept and the passcode from the email.
	redeem, _ := json.Marshal(map[string]string{"secret": danaClaim, "passcode": emailed[1]})
	_, raw := exchangeAPIRequest(t, server, "POST", "/v1/shared/"+scope.Tenant+"/"+scope.Partner+"/invitations/"+approval.Invitation.ID+"/redeem", nil,
		map[string]string{"Content-Type": "application/json"}, redeem, 201)
	var credential struct {
		AccountID string `json:"account_id"`
	}
	if json.Unmarshal(raw, &credential) != nil || credential.AccountID != approval.Guest.ID {
		t.Fatalf("redemption: %s", raw)
	}

	// Refused by the relay: the new guest is revoked, its invitation withdrawn.
	if code := refusal(approve(server, nobody, "nobody-mailed", 502)); code != "registration_mail_failed" {
		t.Fatal(code)
	}
	overview, err := service.DB.GuestRegistrations(ctx, inviter)
	if err != nil {
		t.Fatal(err)
	}
	states := map[string]string{}
	for _, r := range overview.Requests {
		states[r.Email] = r.Status
		if r.Email == "nobody@partner.example" {
			if r.GuestID == nil {
				t.Fatal("the refused approval names no guest")
			}
			g, err := service.DB.GuestStatus(ctx, inviter, *r.GuestID)
			if err != nil || g.Status != "revoked" || len(g.Invitations) == 0 || g.Invitations[0].Status != "withdrawn" || g.Invitations[0].Mail == nil ||
				g.Invitations[0].Mail.State != "recalled" || g.Invitations[0].Mail.Outcome != "relay_refused" {
				t.Fatalf("after a refused email: %+v %v", g, err)
			}
		}
	}
	if states["dana@partner.example"] != "approved" || states["eve@elsewhere.example"] != "pending" || states["nobody@partner.example"] != "approved" {
		t.Fatal("request states", states)
	}
	t.Logf("a sign-up passcode mailed through stock nginx and smtpd and redeemed with the kept claim; an outside address and a server without mail approved nothing; a refused email closed the new guest")
}

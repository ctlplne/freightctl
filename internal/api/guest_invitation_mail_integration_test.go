//go:build integration && securemailpeer

package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/audit"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/notify"
	"github.com/ctlplne/freightctl/internal/store"
)

// TestGuestInvitationsMailedThroughAStockRelay: freightctl emails a guest
// invitation through the operator's stock relay. The email carries the link
// and never the passcode, and the invitation can be redeemed only after the
// relay took it. A relay refusal withdraws the invitation and revokes the new
// guest; a mailed recovery that fails leaves the guest's credential working.
func TestGuestInvitationsMailedThroughAStockRelay(t *testing.T) {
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
	if _, err := service.PathCommand(ctx, scope, "mkdir-clients", store.PathCommand{Operation: "mkdir", Path: "/clients"}); err != nil {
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
	if _, err = service.DB.ChangeAccount(ctx, scope, "create-mail-inviter", store.AccountCommand{Operation: "create", ID: inviterID, CredentialHash: secure.Digest(token.Bytes),
		Policy: &store.AccountPolicy{Label: "mail inviter", Root: "/", Permissions: []string{"read", "write", "list"}}}); err != nil {
		t.Fatal(err)
	}
	if _, err = service.DB.SetGuestDelegation(ctx, scope, "mail-delegation", store.GuestDelegationInput{InviterID: inviterID, Folders: []string{"/clients"}, Permissions: []string{"read", "list"}, MaxDays: 7, MaxGuests: 5}); err != nil {
		t.Fatal(err)
	}
	base := "/v1/tenants/" + scope.Tenant + "/partners/" + scope.Partner
	bearer := func(key string) map[string]string {
		h := map[string]string{"Authorization": "Bearer " + string(token.Bytes), "Content-Type": "application/json"}
		if key != "" {
			h["Idempotency-Key"] = key
		}
		return h
	}
	refusal := func(raw []byte) string {
		var e struct {
			Error string `json:"error"`
		}
		json.Unmarshal(raw, &e)
		return e.Error
	}
	invite := func(srv *httptest.Server, key, label, to string, want int) []byte {
		t.Helper()
		body, _ := json.Marshal(store.GuestInput{Label: label, Root: "/clients", Permissions: []string{"read", "list"}, ExpiresInSeconds: 86400, InvitationSeconds: 3600, MailTo: to})
		_, raw := exchangeAPIRequest(t, srv, "POST", base+"/guests", nil, bearer(key), body, want)
		return raw
	}
	overview := func() store.GuestOverview {
		t.Helper()
		_, raw := exchangeAPIRequest(t, server, "GET", base+"/guests", nil, bearer(""), nil, 200)
		var o store.GuestOverview
		if json.Unmarshal(raw, &o) != nil {
			t.Fatalf("overview: %s", raw)
		}
		return o
	}
	if o := overview(); !slices.Equal(o.MailDomains, []string{"partner.example"}) || len(o.Guests) != 0 {
		t.Fatal("offered domains", o.MailDomains)
	}
	if code := refusal(invite(plain, "no-mail", "Ana", "ana@partner.example", 409)); code != "invitation_mail_unavailable" {
		t.Fatal(code)
	}
	if code := refusal(invite(server, "outside", "Eve", "eve@other.example", 403)); code != "invitation_mail_recipient_not_allowed" {
		t.Fatal(code)
	}
	if o := overview(); len(o.Guests) != 0 {
		t.Fatal("a refused request invited someone")
	}

	// Mailed: the relay took it; the email holds the link, not the passcode.
	var issue store.GuestIssue
	if json.Unmarshal(invite(server, "mailed", "Ana", "ana@partner.example", 201), &issue) != nil || issue.Invitation.Mail == nil || issue.Invitation.Mail.State != "sent" || issue.Secret == "" {
		t.Fatalf("mailed invitation: %+v", issue)
	}
	messages := relay.messages(t)
	if len(messages) != 1 || messages[0].to[0] != "ana@partner.example" {
		t.Fatalf("the relay kept %d messages", len(messages))
	}
	msg, body := decodedMail(t, messages[0].raw)
	if !strings.Contains(body, "https://files.corp.example/#invite="+scope.Tenant+"/"+scope.Partner+"/"+issue.Invitation.ID+"/"+issue.Secret) ||
		strings.Contains(string(messages[0].raw), issue.Passcode) || msg.Header.Get("Freightctl-Invitation-Id") != issue.Invitation.ID {
		t.Fatalf("the email:\n%s", messages[0].raw)
	}
	redemption, _ := json.Marshal(map[string]string{"secret": issue.Secret, "passcode": issue.Passcode})
	_, raw := exchangeAPIRequest(t, server, "POST", "/v1/shared/"+scope.Tenant+"/"+scope.Partner+"/invitations/"+issue.Invitation.ID+"/redeem", nil,
		map[string]string{"Content-Type": "application/json"}, redemption, 201)
	if !bytes.Contains(raw, []byte(`"credential"`)) {
		t.Fatal("no credential from a sent invitation")
	}
	var again store.GuestIssue
	if json.Unmarshal(invite(server, "mailed", "Ana", "ana@partner.example", 200), &again) != nil || !again.Replayed || again.Invitation.Mail.State != "sent" || len(relay.messages(t)) != 1 {
		t.Fatalf("replay: %+v", again)
	}

	// Refused: the invitation is withdrawn and the new guest revoked.
	if code := refusal(invite(server, "refused", "Nobody", "nobody@partner.example", 502)); code != "invitation_mail_failed" {
		t.Fatal(code)
	}
	// A mailed recovery whose reply is lost: withdrawn, but Ana's credential
	// keeps working.
	relay.loseAt.Store(1)
	recoverBody, _ := json.Marshal(store.GuestRecoverInput{InvitationSeconds: 3600, MailTo: "ana@partner.example"})
	_, raw = exchangeAPIRequest(t, server, "POST", base+"/guests/"+issue.Guest.ID+"/recover", nil, bearer("recover-lost"), recoverBody, 502)
	if code := refusal(raw); code != "invitation_mail_failed" {
		t.Fatal(code)
	}
	states := map[string]string{}
	for _, g := range overview().Guests {
		latest := g.Invitations[0]
		mail := "none"
		if latest.Mail != nil {
			mail = latest.Mail.State + "/" + latest.Mail.Outcome
		}
		states[g.Label] = g.Status + "/" + latest.Purpose + "/" + latest.State + "/" + mail
	}
	if states["Ana"] != "active/recover/withdrawn/recalled/relay_unavailable" || states["Nobody"] != "revoked/invite/withdrawn/recalled/relay_refused" {
		t.Fatal("states", states)
	}
	// A failed mailed re-invitation is different from a failed first invite:
	// the existing pending guest stays invited and can be sent a fresh link.
	var pending store.GuestIssue
	if json.Unmarshal(invite(server, "pending", "Pending", "pending@partner.example", 201), &pending) != nil || pending.Guest.Status != "invited" {
		t.Fatal("pending guest", pending)
	}
	mailAgain, _ := json.Marshal(store.GuestRecoverInput{InvitationSeconds: 900, MailTo: "pending@partner.example"})
	relay.loseAt.Store(1)
	_, raw = exchangeAPIRequest(t, server, "POST", base+"/guests/"+pending.Guest.ID+"/reinvite", nil, bearer("reinvite-lost"), mailAgain, 502)
	if code := refusal(raw); code != "invitation_mail_failed" {
		t.Fatal("reinvite mail refusal", code)
	}
	var kept *store.Guest
	for _, g := range overview().Guests {
		if g.ID == pending.Guest.ID {
			kept = &g
			break
		}
	}
	if kept == nil || kept.Status != "invited" || len(kept.Invitations) != 2 || kept.Invitations[0].State != "withdrawn" || kept.Invitations[0].Mail == nil || kept.Invitations[0].Mail.State != "recalled" {
		t.Fatal("failed re-invitation closed the existing guest", kept)
	}
	var renewed store.GuestIssue
	if _, raw = exchangeAPIRequest(t, server, "POST", base+"/guests/"+pending.Guest.ID+"/reinvite", nil, bearer("reinvite-again"), mailAgain, 201); json.Unmarshal(raw, &renewed) != nil || renewed.Guest.ID != pending.Guest.ID || renewed.Invitation.Purpose != "invite" || renewed.Invitation.Mail == nil || renewed.Invitation.Mail.State != "sent" {
		t.Fatal("re-invitation after mail failure", renewed)
	}
	t.Logf("an invitation mailed through stock nginx and smtpd and redeemed; a refused one withdrawn with its new guest revoked; a recovery whose reply was lost withdrawn while the guest stayed active")
}

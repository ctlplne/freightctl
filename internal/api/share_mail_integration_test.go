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

// TestShareLinksMailedThroughAStockRelay: freightctl emails a share link
// through the operator's stock relay (nginx TLS 1.3 in front of a Python
// standard-library SMTP server). The email carries the link and never the
// passcode, and the link opens only after the relay took the email. A relay
// refusal (550) or a reply lost after the end of data recalls the link, even
// though in the second case the email did go out, so no working link is left
// where freightctl cannot account for it. Addresses outside the configured
// domains, and servers without link mail, issue nothing.
func TestShareLinksMailedThroughAStockRelay(t *testing.T) {
	service, scope, admin, plain := browserAPI(t, time.Minute)
	ctx := context.Background()
	relay := startSecureRelay(t, t.TempDir())
	caRef := filepath.Join(t.TempDir(), "relay-ca.pem")
	if err := os.WriteFile(caRef, relay.caPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	lm := &notify.LinkMail{SchemaVersion: 1, LinkBase: "https://files.corp.example", RecipientDomains: []string{"partner.example"},
		Relay: store.NotificationMail{Address: relay.address, ServerName: "relay.corp.example", CAReference: caRef, CASHA256: secure.Digest(relay.caPEM), From: "links@corp.example"}}
	if !lm.Valid() {
		t.Fatal("link mail fixture is invalid")
	}
	server := httptest.NewTLSServer(NewWithOptions(service, &audit.Service{DB: service.DB}, Options{BrowserSessionLifetime: time.Minute, LinkMail: lm}))
	t.Cleanup(server.Close)
	content := []byte("quarterly manifest for the partner")
	file, _, err := service.Accept(ctx, scope, "mail-source", int64(len(content)), secure.Digest(content), bytes.NewReader(content))
	if err != nil {
		t.Fatal(err)
	}
	base := "/v1/tenants/" + scope.Tenant + "/partners/" + scope.Partner
	bearer := func(key string) map[string]string {
		h := map[string]string{"Authorization": "Bearer " + string(admin.Bytes), "Content-Type": "application/json"}
		if key != "" {
			h["Idempotency-Key"] = key
		}
		return h
	}
	create := func(srv *httptest.Server, key, to string, want int) []byte {
		t.Helper()
		body, _ := json.Marshal(store.ShareInput{FileID: file.ID, FileName: "manifest.txt", Recipient: "Acme", ExpiresInSeconds: 3600, MaxDownloads: 2, MailTo: to})
		_, raw := exchangeAPIRequest(t, srv, "POST", base+"/shares", nil, bearer(key), body, want)
		return raw
	}
	refusal := func(raw []byte) string {
		var e struct {
			Error string `json:"error"`
		}
		json.Unmarshal(raw, &e)
		return e.Error
	}
	list := func() (shares []store.Share, domains []string) {
		t.Helper()
		_, raw := exchangeAPIRequest(t, server, "GET", base+"/shares", nil, bearer(""), nil, 200)
		var l struct {
			Shares      []store.Share `json:"shares"`
			MailDomains []string      `json:"mail_domains"`
		}
		if json.Unmarshal(raw, &l) != nil {
			t.Fatalf("list: %s", raw)
		}
		return l.Shares, l.MailDomains
	}

	// Only a server with link mail offers it, and only to its domains.
	if shares, domains := list(); len(shares) != 0 || !slices.Equal(domains, []string{"partner.example"}) {
		t.Fatal("offered domains", domains)
	}
	if _, raw := exchangeAPIRequest(t, plain, "GET", base+"/shares", nil, bearer(""), nil, 200); bytes.Contains(raw, []byte("mail_domains")) {
		t.Fatalf("a server without link mail offered it: %s", raw)
	}
	if code := refusal(create(plain, "no-mail", "ana@partner.example", 409)); code != "share_mail_unavailable" {
		t.Fatal(code)
	}
	if code := refusal(create(server, "outside", "eve@other.example", 403)); code != "share_mail_recipient_not_allowed" {
		t.Fatal(code)
	}
	if shares, _ := list(); len(shares) != 0 {
		t.Fatal("a refused request issued a link")
	}

	// Mailed: the relay took it, the email carries the link and never the
	// passcode, and the link opens.
	var issue store.ShareIssue
	if json.Unmarshal(create(server, "mailed", "ana@partner.example", 201), &issue) != nil || issue.Share.Mail == nil || issue.Share.Mail.State != "sent" ||
		issue.Share.Mail.Address != "ana@partner.example" || issue.Secret == "" || issue.Passcode == "" {
		t.Fatalf("mailed issue: %+v", issue)
	}
	messages := relay.messages(t)
	if len(messages) != 1 || len(messages[0].to) != 1 || messages[0].to[0] != "ana@partner.example" || messages[0].from != "links@corp.example" {
		t.Fatalf("the relay kept %d messages: %+v", len(messages), messages)
	}
	msg, body := decodedMail(t, messages[0].raw)
	link := "https://files.corp.example/#share=" + scope.Tenant + "/" + scope.Partner + "/" + issue.Share.ID + "/" + issue.Secret
	if !strings.Contains(body, link) || strings.Contains(string(messages[0].raw), issue.Passcode) || msg.Header.Get("Freightctl-Share-Id") != issue.Share.ID {
		t.Fatalf("the email:\n%s", messages[0].raw)
	}
	admission, _ := json.Marshal(map[string]string{"secret": issue.Secret, "passcode": issue.Passcode})
	exchangeAPIRequest(t, server, "POST", "/v1/shared/"+scope.Tenant+"/"+scope.Partner+"/"+issue.Share.ID+"/retrievals", nil,
		map[string]string{"Content-Type": "application/json"}, admission, 200)
	// A replay answers what happened and mails nothing again.
	var again store.ShareIssue
	if json.Unmarshal(create(server, "mailed", "ana@partner.example", 200), &again) != nil || !again.Replayed || again.Secret != "" || again.Share.Mail == nil ||
		again.Share.Mail.State != "sent" || len(relay.messages(t)) != 1 {
		t.Fatalf("replay: %+v", again)
	}

	// Refused by the relay: nothing kept, the link recalled.
	if code := refusal(create(server, "refused", "nobody@partner.example", 502)); code != "share_mail_failed" {
		t.Fatal(code)
	}
	// The relay keeps the email but its reply is lost: freightctl cannot
	// know, so the link in that email is recalled too.
	relay.loseAt.Store(1)
	if code := refusal(create(server, "lost", "bea@partner.example", 502)); code != "share_mail_failed" {
		t.Fatal(code)
	}
	messages = relay.messages(t)
	if len(messages) != 2 || messages[1].to[0] != "bea@partner.example" {
		t.Fatalf("the relay kept %d messages", len(messages))
	}
	shares, _ := list()
	states := map[string]string{}
	for _, s := range shares {
		if s.Mail == nil {
			t.Fatal("a link without its mail state", s.ID)
		}
		states[s.Mail.Address] = s.Mail.State + "/" + s.Mail.Outcome + "/" + s.State
	}
	if len(shares) != 3 || states["ana@partner.example"] != "sent/250 accepted/active" || states["nobody@partner.example"] != "recalled/relay_refused/recalled" ||
		states["bea@partner.example"] != "recalled/relay_unavailable/recalled" {
		t.Fatal("states", states)
	}
	_, lostBody := decodedMail(t, messages[1].raw)
	start := strings.Index(lostBody, "#share=")
	parts := strings.Split(strings.Fields(lostBody[start+len("#share="):])[0], "/")
	if len(parts) != 4 {
		t.Fatal("no link in the lost email")
	}
	lostAdmission, _ := json.Marshal(map[string]string{"secret": parts[3], "passcode": "00000-00000"})
	exchangeAPIRequest(t, server, "POST", "/v1/shared/"+scope.Tenant+"/"+scope.Partner+"/"+parts[2]+"/retrievals", nil,
		map[string]string{"Content-Type": "application/json"}, lostAdmission, 410)
	t.Logf("one link mailed through stock nginx and smtpd and opened; one refused with 550 and one whose 250 was lost both recalled; %d emails kept, none with a passcode", len(messages))
}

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

// TestGuestPackagesMailedThroughAStockRelay: freightctl emails a guest
// package link through the operator's stock relay. The email lists the exact
// files and carries the link, never the passcode. The recipient sees
// "awaiting approval" until the approver approves, then the contents. A relay
// refusal recalls the package. A replay mails nothing.
func TestGuestPackagesMailedThroughAStockRelay(t *testing.T) {
	service, scope, admin, plain := browserAPI(t, time.Minute)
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
	var files []store.PackageFile
	for _, name := range []string{"invoices.csv", "packing.pdf"} {
		content := []byte("content of " + name)
		file, _, err := service.Accept(ctx, scope, "mail-package-"+name, int64(len(content)), secure.Digest(content), bytes.NewReader(content))
		if err != nil {
			t.Fatal(err)
		}
		if _, err = service.PathCommand(ctx, scope, "mail-package-publish-"+name, store.PathCommand{Operation: "publish", Path: "/" + name, FileID: file.ID}); err != nil {
			t.Fatal(err)
		}
		files = append(files, store.PackageFile{FileID: file.ID, FileName: name})
	}
	approverCredential := secure.Digest([]byte("mail-package-approver-" + secure.NewID()))
	approverID := secure.NewID()
	if _, err := service.DB.ChangeAccount(ctx, scope, "create-mail-package-approver", store.AccountCommand{Operation: "create", ID: approverID, CredentialHash: approverCredential,
		Policy: &store.AccountPolicy{Label: "approver", Root: "/", Permissions: []string{"read", "list", "inspect", "workflow_approve"}}}); err != nil {
		t.Fatal(err)
	}
	approver := store.Scope{Tenant: scope.Tenant, Partner: scope.Partner, TokenHash: approverCredential}
	base := "/v1/tenants/" + scope.Tenant + "/partners/" + scope.Partner
	bearer := func(key string) map[string]string {
		h := map[string]string{"Authorization": "Bearer " + string(admin.Bytes), "Content-Type": "application/json"}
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
	propose := func(srv *httptest.Server, key, to string, want int) []byte {
		t.Helper()
		body, _ := json.Marshal(store.PackageInput{Recipient: "Acme", ReviewerID: approverID, ExpiresInSeconds: 3600, MaxDownloads: 1, Files: files, MailTo: to})
		_, raw := exchangeAPIRequest(t, srv, "POST", base+"/packages", nil, bearer(key), body, want)
		return raw
	}
	_, raw := exchangeAPIRequest(t, server, "GET", base+"/packages", nil, bearer(""), nil, 200)
	var listed struct {
		MailDomains []string `json:"mail_domains"`
	}
	if json.Unmarshal(raw, &listed) != nil || !slices.Equal(listed.MailDomains, []string{"partner.example"}) {
		t.Fatalf("offered domains: %s", raw)
	}
	if code := refusal(propose(plain, "no-mail", "ana@partner.example", 409)); code != "package_mail_unavailable" {
		t.Fatal(code)
	}
	if code := refusal(propose(server, "outside", "eve@other.example", 403)); code != "package_mail_recipient_not_allowed" {
		t.Fatal(code)
	}

	var issue store.PackageIssue
	if json.Unmarshal(propose(server, "mailed", "ana@partner.example", 201), &issue) != nil || issue.Package.Mail == nil || issue.Package.Mail.State != "sent" || issue.Secret == "" {
		t.Fatalf("mailed package: %+v", issue)
	}
	messages := relay.messages(t)
	if len(messages) != 1 || messages[0].to[0] != "ana@partner.example" {
		t.Fatalf("the relay kept %d messages", len(messages))
	}
	msg, body := decodedMail(t, messages[0].raw)
	if !strings.Contains(body, "https://files.corp.example/#package="+scope.Tenant+"/"+scope.Partner+"/"+issue.Package.ID+"/"+issue.Secret) ||
		!strings.Contains(body, "invoices.csv") || !strings.Contains(body, "packing.pdf") || strings.Contains(string(messages[0].raw), issue.Passcode) ||
		msg.Header.Get("Freightctl-Package-Id") != issue.Package.ID {
		t.Fatalf("the email:\n%s", messages[0].raw)
	}
	open, _ := json.Marshal(map[string]string{"secret": issue.Secret, "passcode": issue.Passcode})
	contents := "/v1/shared/" + scope.Tenant + "/" + scope.Partner + "/packages/" + issue.Package.ID + "/contents"
	_, raw = exchangeAPIRequest(t, server, "POST", contents, nil, map[string]string{"Content-Type": "application/json"}, open, 409)
	if code := refusal(raw); code != "package_awaiting_approval" {
		t.Fatal("before approval:", code)
	}
	if _, err := service.DB.DecidePackage(ctx, approver, "approve-mailed", issue.Package.ID, true, store.PackageDecision{ManifestSHA256: issue.Package.ManifestSHA256}); err != nil {
		t.Fatal(err)
	}
	exchangeAPIRequest(t, server, "POST", contents, nil, map[string]string{"Content-Type": "application/json"}, open, 200)
	var again store.PackageIssue
	if json.Unmarshal(propose(server, "mailed", "ana@partner.example", 200), &again) != nil || !again.Replayed || again.Package.Mail == nil ||
		again.Package.Mail.State != "sent" || len(relay.messages(t)) != 1 {
		t.Fatalf("replay: %+v", again)
	}

	if code := refusal(propose(server, "refused", "nobody@partner.example", 502)); code != "package_mail_failed" {
		t.Fatal(code)
	}
	_, raw = exchangeAPIRequest(t, server, "GET", base+"/packages", nil, bearer(""), nil, 200)
	var l struct {
		Packages []store.Package `json:"packages"`
	}
	if json.Unmarshal(raw, &l) != nil || len(l.Packages) != 2 {
		t.Fatalf("list: %s", raw)
	}
	states := map[string]string{}
	for _, p := range l.Packages {
		states[p.Mail.Address] = p.Mail.State + "/" + p.Mail.Outcome + "/" + p.State
	}
	if states["ana@partner.example"] != "sent/250 accepted/active" || states["nobody@partner.example"] != "recalled/relay_refused/recalled" {
		t.Fatal("states", states)
	}
	t.Logf("a package link mailed through stock nginx and smtpd, opened after approval; a refused one recalled; no email held a passcode")
}

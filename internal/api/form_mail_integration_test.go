//go:build integration && securemailpeer

package api

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/audit"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/notify"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/ctlplne/freightctl/internal/workflow"
)

// TestSecureFormsMailedThroughAStockRelay: freightctl emails a secure form's
// link through the operator's stock relay. The email names the form and
// carries the link, never the passcode, and the link from the email opens
// the form. An address outside the allowed domains, or a server without link
// mail, publishes nothing. A replay mails nothing. A relay refusal closes the
// form; so does a relay that takes the email but whose reply is lost, and
// the link inside that delivered email then answers form_closed.
func TestSecureFormsMailedThroughAStockRelay(t *testing.T) {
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
	if _, err := service.PathCommand(ctx, scope, "mail-form-inbox", store.PathCommand{Operation: "mkdir", Path: "/mailed-forms"}); err != nil {
		t.Fatal(err)
	}
	flows := &workflow.Service{Custody: service}
	draft, err := flows.Draft(ctx, scope, "mail-form-workflow", workflow.DraftRequest{Definition: workflow.Definition{Schema: 2, Name: "Review a mailed form", Steps: []workflow.Step{},
		Program: &workflow.Program{Nodes: []workflow.ProgramNode{{Kind: "keep_local", Reason: "local_review_required"}}}}})
	if err != nil {
		t.Fatal(err)
	}
	var w store.Configuration
	if err = json.Unmarshal(draft.Resource, &w); err != nil {
		t.Fatal(err)
	}
	decided, err := flows.Decide(ctx, scope, w.ID, w.Version, "mail-form-workflow-approve", "approve", workflow.Decision{Hash: w.Hash, Revision: w.Revision})
	if err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(decided.Resource, &w); err != nil {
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
	refusal := func(raw []byte) string {
		var e struct {
			Error string `json:"error"`
		}
		json.Unmarshal(raw, &e)
		return e.Error
	}
	publish := func(srv *httptest.Server, key, title, to string, want int) []byte {
		t.Helper()
		body, _ := json.Marshal(store.FormInput{Title: title, Fields: []store.FormField{{ID: "company", Label: "Company", Kind: "text", Required: true}}, Inbox: "/mailed-forms",
			MaxBytes: 4096, Extensions: []string{".csv"}, Workflow: store.FormWorkflow{ID: w.ID, Version: w.Version, Hash: w.Hash}, MaxSubmissions: 5, ExpiresInSeconds: 86400,
			PasscodeRequired: true, MailTo: to})
		_, raw := exchangeAPIRequest(t, srv, "POST", base+"/forms", nil, bearer(key), body, want)
		return raw
	}
	view := func(form, secret string, want int) []byte {
		t.Helper()
		body, _ := json.Marshal(map[string]string{"secret": secret})
		_, raw := exchangeAPIRequest(t, server, "POST", "/v1/shared/"+scope.Tenant+"/"+scope.Partner+"/forms/"+form+"/view", nil, map[string]string{"Content-Type": "application/json"}, body, want)
		return raw
	}
	link := regexp.MustCompile(`https://files\.corp\.example/#form=([0-9a-f-]{36})/([0-9a-f-]{36})/([0-9a-f-]{36})/([0-9a-f]{64})`)

	_, raw := exchangeAPIRequest(t, server, "GET", base+"/forms", nil, bearer(""), nil, 200)
	var listed struct {
		MailDomains []string `json:"mail_domains"`
	}
	if json.Unmarshal(raw, &listed) != nil || !slices.Equal(listed.MailDomains, []string{"partner.example"}) {
		t.Fatalf("offered domains: %s", raw)
	}
	if _, raw = exchangeAPIRequest(t, plain, "GET", base+"/forms", nil, bearer(""), nil, 200); strings.Contains(string(raw), "mail_domains") {
		t.Fatalf("a server without link mail offered domains: %s", raw)
	}
	if code := refusal(publish(plain, "no-mail", "Statements", "ana@partner.example", 409)); code != "form_mail_unavailable" {
		t.Fatal(code)
	}
	if code := refusal(publish(server, "outside", "Statements", "eve@other.example", 403)); code != "form_mail_recipient_not_allowed" {
		t.Fatal(code)
	}

	var issue store.FormIssue
	if json.Unmarshal(publish(server, "mailed", "Quarterly statements", "ana@partner.example", 201), &issue) != nil || issue.Form.Mail == nil ||
		issue.Form.Mail.State != "sent" || issue.Form.Mail.Outcome != "250 accepted" || issue.Secret == "" || issue.Passcode == "" {
		t.Fatalf("mailed form: %+v", issue)
	}
	messages := relay.messages(t)
	if len(messages) != 1 || messages[0].to[0] != "ana@partner.example" {
		t.Fatalf("the relay kept %d messages", len(messages))
	}
	msg, body := decodedMail(t, messages[0].raw)
	found := link.FindStringSubmatch(body)
	if found == nil || found[1] != scope.Tenant || found[2] != scope.Partner || found[3] != issue.Form.ID || found[4] != issue.Secret ||
		!strings.Contains(body, "Quarterly statements") || !strings.Contains(body, "You also need a passcode") || strings.Contains(string(messages[0].raw), issue.Passcode) ||
		msg.Header.Get("Freightctl-Form-Id") != issue.Form.ID {
		t.Fatalf("the email:\n%s", messages[0].raw)
	}
	var public store.PublicForm
	if json.Unmarshal(view(found[3], found[4], 200), &public) != nil || public.Title != "Quarterly statements" || !public.PasscodeRequired {
		t.Fatal("the link from the email", public)
	}
	var again store.FormIssue
	if json.Unmarshal(publish(server, "mailed", "Quarterly statements", "ana@partner.example", 200), &again) != nil || !again.Replayed || again.Secret != "" ||
		again.Form.Mail == nil || again.Form.Mail.State != "sent" || len(relay.messages(t)) != 1 {
		t.Fatalf("replay: %+v", again)
	}

	// Refused: the form is closed and nothing was delivered.
	if code := refusal(publish(server, "refused", "Refused statements", "nobody@partner.example", 502)); code != "form_mail_failed" {
		t.Fatal(code)
	}
	// Taken but unconfirmed: the relay keeps the email, its 250 is lost, and
	// freightctl closes the form, so the delivered link is dead.
	relay.loseAt.Store(1)
	if code := refusal(publish(server, "lost", "Lost statements", "bob@partner.example", 502)); code != "form_mail_failed" {
		t.Fatal(code)
	}
	messages = relay.messages(t)
	if len(messages) != 2 || messages[1].to[0] != "bob@partner.example" {
		t.Fatalf("the relay kept %d messages", len(messages))
	}
	_, body = decodedMail(t, messages[1].raw)
	lost := link.FindStringSubmatch(body)
	if lost == nil {
		t.Fatalf("the unconfirmed email:\n%s", messages[1].raw)
	}
	if code := refusal(view(lost[3], lost[4], 410)); code != "form_closed" {
		t.Fatal("the link in an unconfirmed email still opens", code)
	}

	_, raw = exchangeAPIRequest(t, server, "GET", base+"/forms", nil, bearer(""), nil, 200)
	var l struct {
		Forms []store.Form `json:"forms"`
	}
	if json.Unmarshal(raw, &l) != nil || len(l.Forms) != 3 {
		t.Fatalf("list: %s", raw)
	}
	states := map[string]string{}
	for _, f := range l.Forms {
		states[f.Mail.Address] = f.Mail.State + "/" + f.Mail.Outcome + "/" + f.Status
	}
	if states["ana@partner.example"] != "sent/250 accepted/open" || states["nobody@partner.example"] != "recalled/relay_refused/closed" ||
		states["bob@partner.example"] != "recalled/relay_unavailable/closed" {
		t.Fatal("states", states)
	}
	t.Logf("a form link mailed through stock nginx and smtpd and opened from the email; a refused one and an unconfirmed one closed; no email held a passcode")
}

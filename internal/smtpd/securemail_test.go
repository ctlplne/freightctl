package smtpd

import (
	"bytes"
	"encoding/json"
	"io"
	"mime/quotedprintable"
	"net/mail"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/mailsend"
	"github.com/ctlplne/freightctl/internal/store"
)

const (
	tTenant  = "11111111-1111-4111-8111-111111111111"
	tPartner = "22222222-2222-4222-8222-222222222222"
	tActor   = "33333333-3333-4333-8333-333333333333"
)

func secureConfig(edit func(m map[string]any)) string {
	m := map[string]any{
		"folder": "/outbound/secure-mail", "link_base_url": "https://files.example.net", "notify_from": "secure-mail@files.example.net",
		"relay":             map[string]any{"address": "192.0.2.25:465", "server_name": "relay.example.net", "ca_reference": "/etc/freightctl/relay-ca.pem", "ca_sha256": strings.Repeat("a", 64)},
		"senders":           []any{map[string]any{"address": "alice@corp.example", "tenant_id": tTenant, "partner_id": tPartner, "actor_id": tActor}},
		"recipient_domains": []any{"partner.example"},
	}
	if edit != nil {
		edit(m)
	}
	b, _ := json.Marshal(map[string]any{"schema_version": 1, "domain": "files.example.net", "routes": []any{map[string]any{"name": "invoices", "directory": "/inbound/mail"}}, "secure_mail": m})
	return string(b)
}

func TestSecureMailConfigurationIsExact(t *testing.T) {
	c, err := ParseConfig(strings.NewReader(secureConfig(nil)))
	if err != nil || c.SecureMail.ExpiresInSeconds != 7*24*3600 || c.SecureMail.MaxDownloads != 3 {
		t.Fatalf("valid secure mail refused or defaults wrong: %v %+v", err, c)
	}
	signedIn := secureConfig(func(m map[string]any) {
		r := m["relay"].(map[string]any)
		r["starttls"], r["user"], r["password_reference"] = true, "svc-files@corp.example", "/etc/freightctl/relay.password"
	})
	if c, err := ParseConfig(strings.NewReader(signedIn)); err != nil || !c.SecureMail.Relay.StartTLS || c.SecureMail.Relay.User != "svc-files@corp.example" {
		t.Fatalf("a STARTTLS relay with a sign-in was refused: %v", err)
	}
	relay := func(k string, v any) func(map[string]any) {
		return func(m map[string]any) { m["relay"].(map[string]any)[k] = v }
	}
	sender := func(k string, v any) func(map[string]any) {
		return func(m map[string]any) { m["senders"].([]any)[0].(map[string]any)[k] = v }
	}
	set := func(k string, v any) func(map[string]any) { return func(m map[string]any) { m[k] = v } }
	for name, edit := range map[string]func(map[string]any){
		"link over http":          set("link_base_url", "http://files.example.net"),
		"link with path":          set("link_base_url", "https://files.example.net/x"),
		"link with user":          set("link_base_url", "https://u@files.example.net"),
		"link with query":         set("link_base_url", "https://files.example.net?x=1"),
		"from another domain":     set("notify_from", "secure-mail@other.example"),
		"from not an address":     set("notify_from", "files.example.net"),
		"root folder":             set("folder", "/"),
		"relative folder":         set("folder", "outbound"),
		"relay by name":           relay("address", "relay.example.net:465"),
		"relay port zero":         relay("address", "192.0.2.25:0"),
		"relative CA":             relay("ca_reference", "relay-ca.pem"),
		"CA digest short":         relay("ca_sha256", "abc"),
		"no senders":              set("senders", []any{}),
		"sender bad address":      sender("address", "alice"),
		"sender bad actor":        sender("actor_id", "x"),
		"no recipient domains":    set("recipient_domains", []any{}),
		"own domain as recipient": set("recipient_domains", []any{"files.example.net"}),
		"upper-case domain":       set("recipient_domains", []any{"Partner.example"}),
		"expiry below 5 minutes":  set("expires_in_seconds", 60),
		"expiry above 30 days":    set("expires_in_seconds", 31*24*3600),
		"too many downloads":      set("max_downloads", 21),
		"unknown field":           set("bcc", "x"),
		"user without password":   relay("user", "svc-files"),
		"password without user":   relay("password_reference", "/etc/freightctl/relay.password"),
		"user with a space": func(m map[string]any) {
			relay("user", "svc files")(m)
			relay("password_reference", "/etc/freightctl/relay.password")(m)
		},
		"relative password": func(m map[string]any) { relay("user", "svc")(m); relay("password_reference", "relay.password")(m) },
		"password is the CA file": func(m map[string]any) {
			relay("user", "svc")(m)
			relay("password_reference", "/etc/freightctl/relay-ca.pem")(m)
		},
		"duplicate sender address": set("senders", []any{map[string]any{"address": "a@corp.example", "tenant_id": tTenant, "partner_id": tPartner, "actor_id": tActor}, map[string]any{"address": "A@corp.example", "tenant_id": tTenant, "partner_id": tPartner, "actor_id": tActor}}),
	} {
		if _, err := ParseConfig(strings.NewReader(secureConfig(edit))); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func testSession(t *testing.T) *session {
	t.Helper()
	c, err := ParseConfig(strings.NewReader(secureConfig(nil)))
	if err != nil {
		t.Fatal(err)
	}
	return &session{s: &Server{cfg: c}, scope: &store.Scope{Tenant: tTenant, Partner: tPartner}, actor: tActor, from: "alice@corp.example"}
}

func TestSecureMailSendersAndRecipientsAreBound(t *testing.T) {
	ss := testSession(t)
	if to, r := ss.secureRecipient("Bob.Smith@PARTNER.example"); r != nil || to != "Bob.Smith@partner.example" {
		t.Fatalf("allowed recipient refused: %v %q", r, to)
	}
	for addr, reason := range map[string]string{"bob@other.example": "secure_recipient_domain", "bob@sub.partner.example": "secure_recipient_domain",
		"bob": "secure_recipient_syntax", `"bob x"@partner.example`: "secure_recipient_syntax", "bob@partner.example\r\nBcc": "secure_recipient_syntax"} {
		if _, r := ss.secureRecipient(addr); r == nil || r.reason != reason {
			t.Errorf("%q: %v", addr, r)
		}
	}
	// Another address, another credential, or another partner may not send.
	for _, mutate := range []func(*session){
		func(s *session) { s.from = "mallory@corp.example" },
		func(s *session) { s.actor = "44444444-4444-4444-8444-444444444444" },
		func(s *session) {
			s.scope = &store.Scope{Tenant: tTenant, Partner: "55555555-5555-4555-8555-555555555555"}
		},
		func(s *session) { s.from = "" },
	} {
		s := testSession(t)
		mutate(s)
		if _, r := s.secureRecipient("bob@partner.example"); r == nil || r.reason != "secure_sender_unbound" {
			t.Errorf("unbound sender allowed: %v", r)
		}
	}
}

func decodedBody(t *testing.T, raw []byte) (*mail.Message, string) {
	t.Helper()
	if !mailsend.ValidMessage(raw) {
		t.Fatal("composed message is not valid on the SMTP wire")
	}
	m, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(quotedprintable.NewReader(m.Body))
	if err != nil {
		t.Fatal(err)
	}
	return m, string(body)
}

func TestSecureMailNotificationCarriesLinksAndTheReceiptCarriesPasscodes(t *testing.T) {
	ss := testSession(t)
	expires := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	links := []issuedLink{
		{share: store.Share{ID: "66666666-6666-4666-8666-666666666666", FileName: "invoice.pdf", FileSize: 12345, FileSHA256: strings.Repeat("b", 64), ExpiresAt: expires}, secret: strings.Repeat("c", 64), passcode: "ABCDE-FGHJK"},
		{share: store.Share{ID: "77777777-7777-4777-8777-777777777777", FileName: "lines.csv", FileSize: 7, FileSHA256: strings.Repeat("d", 64), ExpiresAt: expires}, secret: strings.Repeat("e", 64), passcode: "MNPQR-STVWX"},
	}
	note := strings.Repeat("A long line without breaks ", 80) + "\nSecond line\x07 with a bell‮"
	m := &message{id: "<m1@corp.example>", subject: cleanText("Q4 résumé\r\nBcc: mallory@evil.example", 200), note: cleanText(note, maxNote)}
	now := time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)
	notice := ss.notification("bob@partner.example", "<88888888-8888-4888-8888-888888888888@files.example.net>", m, links, now)
	h, body := decodedBody(t, notice)
	if h.Header.Get("To") != "bob@partner.example" || h.Header.Get("From") != "secure-mail@files.example.net" || h.Header.Get("Reply-To") != "alice@corp.example" ||
		h.Header.Get("Bcc") != "" || len(h.Header["Subject"]) != 1 || h.Header.Get("Auto-Submitted") != "auto-generated" {
		t.Fatalf("notification headers: %v", h.Header)
	}
	for _, l := range links {
		if !strings.Contains(body, "https://files.example.net/#share="+tTenant+"/"+tPartner+"/"+l.share.ID+"/"+l.secret) || !strings.Contains(body, l.share.FileSHA256) {
			t.Fatalf("notification lacks a link or digest: %s", body)
		}
		if strings.Contains(string(notice), l.passcode) || strings.Contains(body, l.passcode) {
			t.Fatal("a passcode travelled with its link")
		}
	}
	if !strings.Contains(body, "> Second line with a bell") || strings.ContainsAny(body, "\x07‮") || !strings.Contains(body, "2026-12-12 10:00 UTC") {
		t.Fatalf("note not quoted and cleaned: %q", body)
	}
	receipt := ss.senderReceipt("bob@partner.example", m, links, now)
	h, body = decodedBody(t, receipt)
	if h.Header.Get("To") != "alice@corp.example" || h.Header.Get("Bcc") != "" {
		t.Fatalf("receipt headers: %v", h.Header)
	}
	for _, l := range links {
		if !strings.Contains(body, l.passcode) || strings.Contains(string(receipt), l.secret) {
			t.Fatal("receipt must carry passcodes and never link secrets")
		}
	}
}

func TestSecureMailSupersedesOnlyTriesPastTheirSendWindow(t *testing.T) {
	now := time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)
	for age, want := range map[time.Duration]bool{0: false, 30 * time.Second: false, secureSendWindow: false, secureSendWindow + time.Minute: false,
		secureSendWindow + time.Minute + time.Second: true, time.Hour: true} {
		if got := supersedable(store.SecureMailAttempt{State: "sending", CreatedAt: now.Add(-age)}, now); got != want {
			t.Errorf("age %v: supersedable %v, want %v", age, got, want)
		}
	}
	for _, state := range []string{"sent", "recalled"} {
		if supersedable(store.SecureMailAttempt{State: state, CreatedAt: now.Add(-time.Hour)}, now) {
			t.Errorf("%s try superseded", state)
		}
	}
}

package notify

import (
	"bytes"
	"encoding/json"
	"io"
	"mime"
	"mime/quotedprintable"
	"net/mail"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/store"
)

func linkMailFixture() LinkMail {
	return LinkMail{SchemaVersion: 1, LinkBase: "https://files.corp.example",
		Relay: store.NotificationMail{Address: "192.0.2.25:465", ServerName: "smtp.corp.example", CAReference: "/etc/freightctl/relay-ca.pem",
			CASHA256: strings.Repeat("a", 64), From: "links@corp.example"},
		RecipientDomains: []string{"partner.example", "supplier.example"}}
}

// The configuration says where links point, which relay carries them and to
// whom freightctl may write; anything looser is refused.
func TestLinkMailConfigurationIsStrict(t *testing.T) {
	good := linkMailFixture()
	if !good.Valid() {
		t.Fatal("a valid configuration was refused")
	}
	for name, change := range map[string]func(*LinkMail){
		"version":              func(m *LinkMail) { m.SchemaVersion = 2 },
		"http link base":       func(m *LinkMail) { m.LinkBase = "http://files.corp.example" },
		"link base with path":  func(m *LinkMail) { m.LinkBase = "https://files.corp.example/x" },
		"link base with slash": func(m *LinkMail) { m.LinkBase = "https://files.corp.example/" },
		"relay names a To":     func(m *LinkMail) { m.Relay.To = "x@partner.example" },
		"relay CA digest":      func(m *LinkMail) { m.Relay.CASHA256 = "nope" },
		"relay hostname":       func(m *LinkMail) { m.Relay.Address = "smtp.corp.example:465" },
		"no From":              func(m *LinkMail) { m.Relay.From = "" },
		"no domains":           func(m *LinkMail) { m.RecipientDomains = nil },
		"upper-case domain":    func(m *LinkMail) { m.RecipientDomains = []string{"Partner.example"} },
		"repeated domain":      func(m *LinkMail) { m.RecipientDomains = []string{"partner.example", "partner.example"} },
		"bare name":            func(m *LinkMail) { m.RecipientDomains = []string{"localhost"} },
		"login without digest": func(m *LinkMail) {
			m.Relay.User, m.Relay.PasswordReference = "freightctl", "/etc/freightctl/.private/relay"
		},
	} {
		m := linkMailFixture()
		change(&m)
		if m.Valid() {
			t.Fatal(name, "was accepted")
		}
	}
	// A file with an unknown field is refused too.
	dir := t.TempDir()
	path := filepath.Join(dir, "link-mail.json")
	raw, _ := json.Marshal(good)
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadLinkMail(path); err != nil {
		t.Fatal("a valid file was refused:", err)
	}
	if err := os.WriteFile(path, append(raw[:len(raw)-1], []byte(`,"extra":1}`)...), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadLinkMail(path); err == nil {
		t.Fatal("an unknown field was accepted")
	}
	if !good.Allowed("ana@partner.example") || good.Allowed("ana@sub.partner.example") || good.Allowed("ana@other.example") || good.Allowed("Ana@Partner.example") ||
		good.Allowed("ana") || good.Domain() != "corp.example" {
		t.Fatal("recipient rule")
	}
}

// The email carries the link (secret after "#") and the exact file, says the
// passcode comes another way and never contains it.
func TestShareMessageCarriesTheLinkButNeverThePasscode(t *testing.T) {
	m := linkMailFixture()
	sh := store.Share{ID: "66666666-1111-4111-8111-111111111111", FileName: "Q4 report.csv", FileSize: 1234, FileSHA256: strings.Repeat("c", 64), MaxDownloads: 3,
		ExpiresAt: time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC), Recipient: "Acme receiving"}
	secret := strings.Repeat("b", 64)
	raw := m.ShareMessage("ana@partner.example", "<11111111-2222-4333-8444-555555555555@corp.example>", "tenant", "partner", secret, sh, time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC))
	msg, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	subject, _ := new(mime.WordDecoder).DecodeHeader(msg.Header.Get("Subject"))
	body, _ := io.ReadAll(quotedprintable.NewReader(msg.Body))
	text := string(body)
	if msg.Header.Get("From") != "<links@corp.example>" || msg.Header.Get("To") != "<ana@partner.example>" || subject != "A file was shared with you: Q4 report.csv" ||
		msg.Header.Get("Message-ID") != "<11111111-2222-4333-8444-555555555555@corp.example>" || msg.Header.Get("Auto-Submitted") != "auto-generated" ||
		msg.Header.Get("Freightctl-Share-Id") != sh.ID {
		t.Fatalf("headers: %v %q", msg.Header, subject)
	}
	if !strings.Contains(text, "https://files.corp.example/#share=tenant/partner/"+sh.ID+"/"+secret) || !strings.Contains(text, "1234 bytes") ||
		!strings.Contains(text, strings.Repeat("c", 64)) || !strings.Contains(text, "2026-12-27 10:00 UTC") || !strings.Contains(text, "3 downloads") ||
		!strings.Contains(text, "never in this email") || strings.Contains(strings.ToLower(text), "passcode:") {
		t.Fatalf("body:\n%s", text)
	}
}

// An invitation's email carries the link that collects the guest's own
// credential and says how to sign in afterwards; never the passcode.
func TestInvitationMessageCarriesTheLinkButNeverThePasscode(t *testing.T) {
	m := linkMailFixture()
	secret := strings.Repeat("d", 64)
	for _, purpose := range []string{"invite", "recover"} {
		i := store.GuestInvitation{ID: "77777777-1111-4111-8111-111111111111", Purpose: purpose, ExpiresAt: time.Date(2026, 12, 21, 9, 0, 0, 0, time.UTC)}
		raw := m.InvitationMessage("ana@partner.example", "<11111111-2222-4333-8444-555555555555@corp.example>", "tenant", "partner", secret, i, time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC))
		msg, err := mail.ReadMessage(bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		subject, _ := new(mime.WordDecoder).DecodeHeader(msg.Header.Get("Subject"))
		body, _ := io.ReadAll(quotedprintable.NewReader(msg.Body))
		text := string(body)
		want := map[string]string{"invite": "You are invited to exchange files", "recover": "Collect your new freightctl credential"}[purpose]
		if subject != want || msg.Header.Get("Freightctl-Invitation-Id") != i.ID || msg.Header.Get("To") != "<ana@partner.example>" ||
			!strings.Contains(text, "https://files.corp.example/#invite=tenant/partner/"+i.ID+"/"+secret) || !strings.Contains(text, "2026-12-21 09:00 UTC") ||
			!strings.Contains(text, "never in this email") || strings.Contains(strings.ToLower(text), "passcode:") {
			t.Fatalf("%s: %q\n%s", purpose, subject, text)
		}
	}
}

// A package's email lists each exact file, carries the link, says the files
// open once approved, and never contains the passcode.
func TestPackageMessageListsTheFilesButNeverThePasscode(t *testing.T) {
	m := linkMailFixture()
	secret := strings.Repeat("e", 64)
	p := store.Package{ID: "88888888-1111-4111-8111-111111111111", MaxDownloads: 2, ExpiresAt: time.Date(2026, 12, 22, 9, 0, 0, 0, time.UTC),
		Members: []store.PackageMember{{Ordinal: 1, FileName: "a.csv", FileSize: 10, FileSHA256: strings.Repeat("1", 64)}, {Ordinal: 2, FileName: "b.pdf", FileSize: 20, FileSHA256: strings.Repeat("2", 64)}}}
	raw := m.PackageMessage("ana@partner.example", "<11111111-2222-4333-8444-555555555555@corp.example>", "tenant", "partner", secret, p, time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC))
	msg, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	subject, _ := new(mime.WordDecoder).DecodeHeader(msg.Header.Get("Subject"))
	body, _ := io.ReadAll(quotedprintable.NewReader(msg.Body))
	text := string(body)
	if subject != "Files were sent to you: 2 files" || msg.Header.Get("Freightctl-Package-Id") != p.ID ||
		!strings.Contains(text, "https://files.corp.example/#package=tenant/partner/"+p.ID+"/"+secret) || !strings.Contains(text, "a.csv, 10 bytes, SHA-256 "+strings.Repeat("1", 64)) ||
		!strings.Contains(text, "b.pdf, 20 bytes") || !strings.Contains(text, "must approve the files first") || !strings.Contains(text, "2 downloads of each file") ||
		!strings.Contains(text, "never in this email") || strings.Contains(strings.ToLower(text), "passcode:") {
		t.Fatalf("%q\n%s", subject, text)
	}
}

func TestFormMessageCarriesTheLinkButNeverThePasscode(t *testing.T) {
	m := linkMailFixture()
	secret := strings.Repeat("f", 64)
	f := store.Form{ID: "99999999-1111-4111-8111-111111111111", Title: "Quarterly statement", Extensions: []string{".csv", ".pdf"}, MaxBytes: 1048576,
		Fields: []store.FormField{{ID: "account", Label: "Account", Kind: "text"}, {ID: "period", Label: "Period", Kind: "date"}}, ExpiresAt: time.Date(2026, 12, 27, 9, 0, 0, 0, time.UTC)}
	read := func(f store.Form) (string, string, *mail.Message) {
		t.Helper()
		raw := m.FormMessage("ana@partner.example", "<11111111-2222-4333-8444-555555555555@corp.example>", "tenant", "partner", secret, f, time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC))
		msg, err := mail.ReadMessage(bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		subject, _ := new(mime.WordDecoder).DecodeHeader(msg.Header.Get("Subject"))
		body, _ := io.ReadAll(quotedprintable.NewReader(msg.Body))
		return subject, string(body), msg
	}
	subject, text, msg := read(f)
	if subject != "Please fill in: Quarterly statement" || msg.Header.Get("Freightctl-Form-Id") != f.ID ||
		!strings.Contains(text, "https://files.corp.example/#form=tenant/partner/"+f.ID+"/"+secret) || !strings.Contains(text, "asks 2 questions and takes one file (.csv, .pdf), up to 1048576 bytes") ||
		!strings.Contains(text, "until 2026-12-27 09:00 UTC") || strings.Contains(strings.ToLower(text), "passcode") {
		t.Fatalf("%q\n%s", subject, text)
	}
	f.PasscodeRequired = true
	if _, text, _ = read(f); !strings.Contains(text, "You also need a passcode") || !strings.Contains(text, "never in this email") || strings.Contains(strings.ToLower(text), "passcode:") {
		t.Fatalf("passcode form:\n%s", text)
	}
}

func TestRegistrationMessageCarriesThePasscodeButNeverTheLink(t *testing.T) {
	m := linkMailFixture()
	a := store.GuestRegistrationApproval{Request: store.GuestRegistrationRequest{ID: "77777777-1111-4111-8111-111111111111", FormLabel: "Acme supplier access", Name: "Dana", Email: "dana@partner.example"},
		Invitation: store.GuestInvitation{ID: "66666666-1111-4111-8111-111111111111", ExpiresAt: time.Date(2026, 12, 21, 9, 0, 0, 0, time.UTC)}, Passcode: "K7M2Q-9XRTB"}
	raw := m.RegistrationMessage("dana@partner.example", "<11111111-2222-4333-8444-555555555555@corp.example>", a, time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC))
	msg, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	subject, _ := new(mime.WordDecoder).DecodeHeader(msg.Header.Get("Subject"))
	body, _ := io.ReadAll(quotedprintable.NewReader(msg.Body))
	text := string(body)
	if subject != "Your guest access was approved" || msg.Header.Get("Freightctl-Registration-Id") != a.Request.ID || msg.Header.Get("To") != "<dana@partner.example>" ||
		!strings.Contains(text, "approved: Acme supplier access") || !strings.Contains(text, "Your passcode is: K7M2Q-9XRTB") ||
		!strings.Contains(text, "until 2026-12-21 09:00 UTC") || strings.Contains(text, "#invite=") || strings.Contains(text, "#request=") || strings.Contains(text, "https://") {
		t.Fatalf("%q\n%s", subject, text)
	}
}

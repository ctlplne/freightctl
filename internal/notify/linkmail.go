package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/quotedprintable"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ctlplne/freightctl/internal/admission"
	"github.com/ctlplne/freightctl/internal/egress"
	"github.com/ctlplne/freightctl/internal/store"
)

// LinkMail is serve's own email of links (share links), configured once per
// deployment with --link-mail-config. Think of the front desk posting a
// locker card for you: it uses the building's own mail room (Relay, reached
// over TLS against a pinned CA), writes the building's public address on the
// card (LinkBase), and posts only to the outside organizations it was told it
// may write to (RecipientDomains), so nobody can turn it into a mailer for
// anyone. The passcode never goes on the card.
type LinkMail struct {
	SchemaVersion    int                    `json:"schema_version"`
	LinkBase         string                 `json:"link_base_url"`
	Relay            store.NotificationMail `json:"relay"`
	RecipientDomains []string               `json:"recipient_domains"`
}

// ErrLinkMailConfig reports a link mail configuration freightctl refuses.
var ErrLinkMailConfig = errors.New("link mail configuration is invalid")

var linkDomain = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)

// LoadLinkMail reads a strict JSON configuration of at most 16 KiB.
func LoadLinkMail(path string) (*LinkMail, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, ErrLinkMailConfig
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, 16<<10+1))
	if err != nil || len(raw) > 16<<10 {
		return nil, ErrLinkMailConfig
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	var m LinkMail
	if d.Decode(&m) != nil || d.More() || !m.Valid() {
		return nil, ErrLinkMailConfig
	}
	return &m, nil
}

// Valid checks the shape: version 1, an https origin with no path, a relay
// whose recipient is left empty (each email names its own), and one to 64
// distinct lower-case recipient domains.
func (m *LinkMail) Valid() bool {
	if m == nil || m.SchemaVersion != 1 || m.Relay.To != "" || len(m.RecipientDomains) < 1 || len(m.RecipientDomains) > 64 {
		return false
	}
	u, err := url.Parse(m.LinkBase)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Host == "" || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" || u.String() != m.LinkBase {
		return false
	}
	relay := m.Relay
	relay.To = relay.From
	if !store.ValidNotificationMail(&relay) || !store.ValidMailAddress(relay.From) {
		return false
	}
	for i, d := range m.RecipientDomains {
		if !linkDomain.MatchString(d) || len(d) > 253 || slices.Contains(m.RecipientDomains[:i], d) {
			return false
		}
	}
	return true
}

// Allowed reports whether freightctl may email a link to address: a plain
// address in one of the configured domains, exactly (not a subdomain).
func (m *LinkMail) Allowed(address string) bool {
	return store.ValidMailAddress(address) && slices.Contains(m.RecipientDomains, store.MailDomain(address))
}

// Domain names this mail system in Message-IDs: the From address's domain.
func (m *LinkMail) Domain() string { return store.MailDomain(m.Relay.From) }

// Send delivers one prepared message to one address through the relay, with
// SendMessage's answers: 250 accepted, the relay's code when it refused, 0
// with an error when no answer arrived.
func (m *LinkMail) Send(ctx context.Context, to string, message func(time.Time) []byte) (int, error) {
	relay := m.Relay
	relay.To = to
	var status int
	var err error
	admission.Elsewhere(ctx, func() { status, err = SendMessage(egress.Configured(ctx), &relay, message) })
	return status, err
}

// ShareMessage is a share link's email: plain text, the link (with its secret
// after "#", which a browser never sends to a server), the exact file it
// opens and when it stops working. It says the passcode comes another way
// and never contains it.
func (m *LinkMail) ShareMessage(to, notification, tenant, partner, secret string, sh store.Share, now time.Time) []byte {
	var body bytes.Buffer
	qp := quotedprintable.NewWriter(&body)
	fmt.Fprintf(qp, "A file was shared with you through freightctl.\r\n\r\nFile: %s\r\nSize: %d bytes\r\nSHA-256: %s\r\n\r\n", sh.FileName, sh.FileSize, sh.FileSHA256)
	fmt.Fprintf(qp, "Open this link to download it:\r\n%s/#share=%s/%s/%s/%s\r\n\r\n", m.LinkBase, tenant, partner, sh.ID, secret)
	fmt.Fprintf(qp, "You also need a passcode. The person who shared the file gives it to you another way, for example by phone. It is never in this email.\r\n\r\n")
	fmt.Fprintf(qp, "The link works until %s UTC and for at most %s.\r\nIf you did not expect this file, do not open the link.\r\n",
		sh.ExpiresAt.UTC().Format("2006-01-02 15:04"), plural(sh.MaxDownloads, "download"))
	qp.Close()
	var out bytes.Buffer
	for _, h := range [][2]string{
		{"From", "<" + m.Relay.From + ">"},
		{"To", "<" + to + ">"},
		{"Subject", mime.QEncoding.Encode("utf-8", "A file was shared with you: "+sh.FileName)},
		{"Date", now.UTC().Format(time.RFC1123Z)},
		{"Message-ID", notification},
		{"Auto-Submitted", "auto-generated"},
		{"MIME-Version", "1.0"},
		{"Content-Type", "text/plain; charset=utf-8"},
		{"Content-Transfer-Encoding", "quoted-printable"},
		{"Freightctl-Share-Id", sh.ID},
	} {
		out.WriteString(h[0] + ": " + h[1] + "\r\n")
	}
	out.WriteString("\r\n")
	out.Write(bytes.ReplaceAll(bytes.ReplaceAll(body.Bytes(), []byte("\r\n"), []byte("\n")), []byte("\n"), []byte("\r\n")))
	return out.Bytes()
}

// InvitationMessage is a guest invitation's email: plain text, the link that
// collects the guest's own credential (its secret after "#"), when the
// invitation stops working, and how the guest signs in afterwards. It says
// the passcode comes another way and never contains it.
func (m *LinkMail) InvitationMessage(to, notification, tenant, partner, secret string, i store.GuestInvitation, now time.Time) []byte {
	var body bytes.Buffer
	qp := quotedprintable.NewWriter(&body)
	what := "You are invited to exchange files through freightctl."
	if i.Purpose == "recover" {
		what = "A new credential was arranged for your freightctl guest account. Collecting it replaces the old one."
	}
	fmt.Fprintf(qp, "%s\r\n\r\nOpen this link to collect your credential:\r\n%s/#invite=%s/%s/%s/%s\r\n\r\n", what, m.LinkBase, tenant, partner, i.ID, secret)
	fmt.Fprintf(qp, "You also need a passcode. The person who invited you gives it to you another way, for example by phone. It is never in this email.\r\n\r\n")
	fmt.Fprintf(qp, "The link works once, until %s UTC. The page gives you a credential file to save; then sign in at %s with the tenant ID, the partner ID and that file.\r\n",
		i.ExpiresAt.UTC().Format("2006-01-02 15:04"), m.LinkBase)
	fmt.Fprintf(qp, "If you did not expect this invitation, do not open the link.\r\n")
	qp.Close()
	subject := "You are invited to exchange files"
	if i.Purpose == "recover" {
		subject = "Collect your new freightctl credential"
	}
	var out bytes.Buffer
	for _, h := range [][2]string{
		{"From", "<" + m.Relay.From + ">"},
		{"To", "<" + to + ">"},
		{"Subject", mime.QEncoding.Encode("utf-8", subject)},
		{"Date", now.UTC().Format(time.RFC1123Z)},
		{"Message-ID", notification},
		{"Auto-Submitted", "auto-generated"},
		{"MIME-Version", "1.0"},
		{"Content-Type", "text/plain; charset=utf-8"},
		{"Content-Transfer-Encoding", "quoted-printable"},
		{"Freightctl-Invitation-Id", i.ID},
	} {
		out.WriteString(h[0] + ": " + h[1] + "\r\n")
	}
	out.WriteString("\r\n")
	out.Write(bytes.ReplaceAll(bytes.ReplaceAll(body.Bytes(), []byte("\r\n"), []byte("\n")), []byte("\n"), []byte("\r\n")))
	return out.Bytes()
}

// PackageMessage is a guest package's email: plain text, each file's name,
// size and SHA-256, the link (its secret after "#"), that the files open
// once the named approver approves them, and when the package stops working.
// It says the passcode comes another way and never contains it.
func (m *LinkMail) PackageMessage(to, notification, tenant, partner, secret string, p store.Package, now time.Time) []byte {
	var body bytes.Buffer
	qp := quotedprintable.NewWriter(&body)
	fmt.Fprintf(qp, "Files were sent to you through freightctl: %s.\r\n\r\n", plural(len(p.Members), "file"))
	for _, f := range p.Members {
		fmt.Fprintf(qp, "- %s, %d bytes, SHA-256 %s\r\n", f.FileName, f.FileSize, f.FileSHA256)
	}
	fmt.Fprintf(qp, "\r\nOpen this link to download them:\r\n%s/#package=%s/%s/%s/%s\r\n\r\n", m.LinkBase, tenant, partner, p.ID, secret)
	fmt.Fprintf(qp, "A colleague of the sender must approve the files first. Until then the page says the package is waiting; try again later.\r\n\r\n")
	fmt.Fprintf(qp, "You also need a passcode. The sender gives it to you another way, for example by phone. It is never in this email.\r\n\r\n")
	fmt.Fprintf(qp, "The link works until %s UTC and for at most %s of each file.\r\nIf you did not expect these files, do not open the link.\r\n",
		p.ExpiresAt.UTC().Format("2006-01-02 15:04"), plural(p.MaxDownloads, "download"))
	qp.Close()
	var out bytes.Buffer
	for _, h := range [][2]string{
		{"From", "<" + m.Relay.From + ">"},
		{"To", "<" + to + ">"},
		{"Subject", mime.QEncoding.Encode("utf-8", "Files were sent to you: "+plural(len(p.Members), "file"))},
		{"Date", now.UTC().Format(time.RFC1123Z)},
		{"Message-ID", notification},
		{"Auto-Submitted", "auto-generated"},
		{"MIME-Version", "1.0"},
		{"Content-Type", "text/plain; charset=utf-8"},
		{"Content-Transfer-Encoding", "quoted-printable"},
		{"Freightctl-Package-Id", p.ID},
	} {
		out.WriteString(h[0] + ": " + h[1] + "\r\n")
	}
	out.WriteString("\r\n")
	out.Write(bytes.ReplaceAll(bytes.ReplaceAll(body.Bytes(), []byte("\r\n"), []byte("\n")), []byte("\n"), []byte("\r\n")))
	return out.Bytes()
}

// FormMessage is a secure form's email: plain text, the form's title, how
// many questions it asks and which file it takes, the link (its secret after
// "#"), and when it stops working. A passcode form's email says the passcode
// comes another way and never contains it.
func (m *LinkMail) FormMessage(to, notification, tenant, partner, secret string, f store.Form, now time.Time) []byte {
	var body bytes.Buffer
	qp := quotedprintable.NewWriter(&body)
	fmt.Fprintf(qp, "You were asked to fill in a secure form through freightctl: %s.\r\n\r\n", f.Title)
	fmt.Fprintf(qp, "It asks %s and takes one file (%s), up to %d bytes.\r\n\r\n", plural(len(f.Fields), "question"), strings.Join(f.Extensions, ", "), f.MaxBytes)
	fmt.Fprintf(qp, "Open this link to fill it in:\r\n%s/#form=%s/%s/%s/%s\r\n\r\n", m.LinkBase, tenant, partner, f.ID, secret)
	if f.PasscodeRequired {
		fmt.Fprintf(qp, "You also need a passcode. The person who asked gives it to you another way, for example by phone. It is never in this email.\r\n\r\n")
	}
	fmt.Fprintf(qp, "The link works until %s UTC.\r\nIf you did not expect this request, do not open the link.\r\n", f.ExpiresAt.UTC().Format("2006-01-02 15:04"))
	qp.Close()
	var out bytes.Buffer
	for _, h := range [][2]string{
		{"From", "<" + m.Relay.From + ">"},
		{"To", "<" + to + ">"},
		{"Subject", mime.QEncoding.Encode("utf-8", "Please fill in: "+f.Title)},
		{"Date", now.UTC().Format(time.RFC1123Z)},
		{"Message-ID", notification},
		{"Auto-Submitted", "auto-generated"},
		{"MIME-Version", "1.0"},
		{"Content-Type", "text/plain; charset=utf-8"},
		{"Content-Transfer-Encoding", "quoted-printable"},
		{"Freightctl-Form-Id", f.ID},
	} {
		out.WriteString(h[0] + ": " + h[1] + "\r\n")
	}
	out.WriteString("\r\n")
	out.Write(bytes.ReplaceAll(bytes.ReplaceAll(body.Bytes(), []byte("\r\n"), []byte("\n")), []byte("\n"), []byte("\r\n")))
	return out.Bytes()
}

// RegistrationMessage is the email of an approved guest sign-up, to the
// address the person gave: plain text with the form's name, the passcode and
// how to use it. Unlike every other link email it carries the passcode and
// never the link: the person kept the link when they asked, and the passcode
// does nothing without it. Reaching them at that address is the check.
func (m *LinkMail) RegistrationMessage(to, notification string, a store.GuestRegistrationApproval, now time.Time) []byte {
	var body bytes.Buffer
	qp := quotedprintable.NewWriter(&body)
	fmt.Fprintf(qp, "Your request for guest access was approved: %s.\r\n\r\n", a.Request.FormLabel)
	fmt.Fprintf(qp, "Your passcode is: %s\r\n\r\n", a.Passcode)
	fmt.Fprintf(qp, "Open the request link you kept when you asked (it is not in this email) and enter this passcode to collect your guest credential. ")
	fmt.Fprintf(qp, "It works until %s UTC, and five wrong tries lock it.\r\n\r\n", a.Invitation.ExpiresAt.UTC().Format("2006-01-02 15:04"))
	fmt.Fprintf(qp, "If you did not ask for access, ignore this email: without the request link the passcode does nothing.\r\n")
	qp.Close()
	var out bytes.Buffer
	for _, h := range [][2]string{
		{"From", "<" + m.Relay.From + ">"},
		{"To", "<" + to + ">"},
		{"Subject", mime.QEncoding.Encode("utf-8", "Your guest access was approved")},
		{"Date", now.UTC().Format(time.RFC1123Z)},
		{"Message-ID", notification},
		{"Auto-Submitted", "auto-generated"},
		{"MIME-Version", "1.0"},
		{"Content-Type", "text/plain; charset=utf-8"},
		{"Content-Transfer-Encoding", "quoted-printable"},
		{"Freightctl-Registration-Id", a.Request.ID},
	} {
		out.WriteString(h[0] + ": " + h[1] + "\r\n")
	}
	out.WriteString("\r\n")
	out.Write(bytes.ReplaceAll(bytes.ReplaceAll(body.Bytes(), []byte("\r\n"), []byte("\n")), []byte("\n"), []byte("\r\n")))
	return out.Bytes()
}

func plural(n int, word string) string {
	if n == 1 {
		return "1 " + word
	}
	return strconv.Itoa(n) + " " + word + "s"
}

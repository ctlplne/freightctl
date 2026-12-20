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
	"time"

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
	return SendMessage(ctx, &relay, message)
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

func plural(n int, word string) string {
	if n == 1 {
		return "1 " + word
	}
	return strconv.Itoa(n) + " " + word + "s"
}

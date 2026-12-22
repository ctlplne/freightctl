// Package smtpd is the inbound mail drop: partners send files as attachments
// to an implicit-TLS SMTP listener, and each message's attachments land in
// custody followed by a ready manifest. Think of it as a locked mail slot in
// the warehouse wall: the "250 OK" receipt is only handed back once every
// attachment and the packing list are on the shelf.
package smtpd

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/ctlplne/freightctl/internal/vpath"
)

var ErrConfiguration = errors.New("invalid mail drop configuration")

// Route maps one recipient local part (invoices@files.example.net) to one
// virtual folder. Each message gets its own subfolder there.
type Route struct {
	Name      string `json:"name"`
	Directory string `json:"directory"`
	// AS1 makes this route an AS1 receiving point for one trading partner:
	// only signed and encrypted S/MIME from that partner is accepted.
	AS1 *AS1Route `json:"as1,omitempty"`
}

type Config struct {
	Schema int `json:"schema_version"`
	// Domain is the only recipient domain accepted.
	Domain string  `json:"domain"`
	Routes []Route `json:"routes"`
	// MaxMessageBytes bounds the whole message as sent (after dot-unstuffing).
	MaxMessageBytes int64 `json:"max_message_bytes,omitempty"`
	MaxAttachments  int   `json:"max_attachments,omitempty"`
	// MaxSessions bounds open connections; MaxReceiving times MaxMessageBytes
	// is the memory all messages may hold while they arrive and are stored.
	MaxSessions           int `json:"max_sessions,omitempty"`
	MaxReceiving          int `json:"max_receiving,omitempty"`
	CommandTimeoutSeconds int `json:"command_timeout_seconds,omitempty"`
	DataTimeoutSeconds    int `json:"data_timeout_seconds,omitempty"`
	// AS1Reconcile names the delivery operator credential the mail drop uses
	// to complete a sent AS1 delivery as soon as the partner's receipt for it
	// is filed. Without it, an operator or scheduler runs reconcile.
	AS1Reconcile *ReconcileCredential `json:"as1_reconcile,omitempty"`
	// SecureMail lets bound senders mail attachments to outside recipients
	// as share links instead of bytes. Without it the listener never sends
	// mail and accepts only its own drop addresses.
	SecureMail *SecureMail `json:"secure_mail,omitempty"`
}

// SecureMail is the outbound side: attachments land in Folder, each becomes
// one share link for the one recipient, and the links go out through Relay
// from NotifyFrom. Only Senders may use it, each address bound to exactly
// one credential, and only to RecipientDomains.
type SecureMail struct {
	Folder           string          `json:"folder"`
	LinkBase         string          `json:"link_base_url"`
	NotifyFrom       string          `json:"notify_from"`
	Relay            SecureMailRelay `json:"relay"`
	Senders          []SecureSender  `json:"senders"`
	RecipientDomains []string        `json:"recipient_domains"`
	ExpiresInSeconds int64           `json:"expires_in_seconds,omitempty"`
	MaxDownloads     int             `json:"max_downloads,omitempty"`
}

// SecureMailRelay is the operator's mail server: TLS 1.3 to a numeric
// address, verified against a pinned CA file, either at once (implicit TLS,
// 465) or after STARTTLS (submission, 587). With User and PasswordFile set,
// freightctl signs in with AUTH PLAIN after TLS; otherwise the relay must
// accept this host by its own rules.
type SecureMailRelay struct {
	Address      string `json:"address"`
	ServerName   string `json:"server_name"`
	CAFile       string `json:"ca_reference"`
	CASHA256     string `json:"ca_sha256"`
	StartTLS     bool   `json:"starttls,omitempty"`
	User         string `json:"user,omitempty"`
	PasswordFile string `json:"password_reference,omitempty"`
}

var relayUser = regexp.MustCompile(`^[\x21-\x7e]{1,255}$`)

// SecureSender binds one mailbox address to one credential. A session may
// send secure mail only as an address bound to the credential it signed in
// with, so one person's token cannot send in another's name.
type SecureSender struct {
	Address string `json:"address"`
	Tenant  string `json:"tenant_id"`
	Partner string `json:"partner_id"`
	Actor   string `json:"actor_id"`
}

var (
	mailLocal = regexp.MustCompile(`^[A-Za-z0-9!#$%&'*+/=?^_` + "`" + `{|}~.-]{1,64}$`)
	hexDigest = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// mailAddress accepts a plain dot-atom address with a lower-case domain,
// the only form secure mail writes into headers.
func mailAddress(v string) bool {
	local, domain, ok := strings.Cut(v, "@")
	return ok && len(v) <= 200 && mailLocal.MatchString(local) && !strings.HasPrefix(local, ".") && !strings.HasSuffix(local, ".") && !strings.Contains(local, "..") &&
		len(domain) <= 253 && domainName.MatchString(domain) && strings.Contains(domain, ".")
}

func validPort(p string) bool {
	n, err := strconv.Atoi(p)
	return err == nil && n >= 1 && n <= 65535 && strconv.Itoa(n) == p
}

func (m *SecureMail) valid(domain string) bool {
	if m.ExpiresInSeconds == 0 {
		m.ExpiresInSeconds = 7 * 24 * 3600
	}
	if m.MaxDownloads == 0 {
		m.MaxDownloads = 3
	}
	dir, err := vpath.Canonical(m.Folder)
	if err != nil || dir != m.Folder || dir == "/" || vpath.ControlPath(dir) || len(dir) > 512 {
		return false
	}
	u, err := url.Parse(m.LinkBase)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Host == "" || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" || u.String() != m.LinkBase {
		return false
	}
	host := strings.ToLower(u.Hostname())
	if host != u.Hostname() || !domainName.MatchString(host) && net.ParseIP(host) == nil {
		return false
	}
	if _, d, _ := strings.Cut(m.NotifyFrom, "@"); !mailAddress(m.NotifyFrom) || d != domain {
		return false
	}
	r := m.Relay
	host, port, err := net.SplitHostPort(r.Address)
	if err != nil || net.ParseIP(host) == nil || !validPort(port) || !domainName.MatchString(r.ServerName) || len(r.ServerName) > 253 ||
		!secure.ValidAS2CertificateReference(r.CAFile) || !hexDigest.MatchString(r.CASHA256) {
		return false
	}
	// A relay sign-in names a user and a protected password file, never the
	// password itself; both or neither.
	if (r.User == "") != (r.PasswordFile == "") || r.User != "" && (!relayUser.MatchString(r.User) ||
		!secure.ValidAS2CertificateReference(r.PasswordFile) || r.PasswordFile == r.CAFile) {
		return false
	}
	if m.ExpiresInSeconds < int64(store.ShareMinLifetime/time.Second) || m.ExpiresInSeconds > int64(store.ShareMaxLifetime/time.Second) ||
		m.MaxDownloads < 1 || m.MaxDownloads > store.ShareMaxDownloads || len(m.Senders) < 1 || len(m.Senders) > 256 || len(m.RecipientDomains) < 1 || len(m.RecipientDomains) > 64 {
		return false
	}
	seen := map[string]bool{}
	for _, s := range m.Senders {
		if !mailAddress(s.Address) || seen[strings.ToLower(s.Address)] || !store.ValidID(s.Tenant) || !store.ValidID(s.Partner) || !store.ValidID(s.Actor) {
			return false
		}
		seen[strings.ToLower(s.Address)] = true
	}
	domains := map[string]bool{}
	for _, d := range m.RecipientDomains {
		if len(d) > 253 || !domainName.MatchString(d) || !strings.Contains(d, ".") || domains[d] || d == domain {
			return false
		}
		domains[d] = true
	}
	return true
}

// ReconcileCredential is a protected reference to a delivery operator's
// token, never the token itself.
type ReconcileCredential struct {
	Tenant              string `json:"tenant_id"`
	Partner             string `json:"partner_id"`
	CredentialReference string `json:"credential_reference"`
}

var (
	routeName  = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	domainName = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$`)
)

// ParseConfig reads strict JSON (unknown fields refused), applies defaults and
// checks every bound.
func ParseConfig(r io.Reader) (*Config, error) {
	data, err := io.ReadAll(io.LimitReader(r, 64<<10+1))
	if err != nil || len(data) > 64<<10 {
		return nil, ErrConfiguration
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	var c Config
	if d.Decode(&c) != nil || d.More() {
		return nil, ErrConfiguration
	}
	def := func(v *int, value int) {
		if *v == 0 {
			*v = value
		}
	}
	if c.MaxMessageBytes == 0 {
		c.MaxMessageBytes = 10 << 20
	}
	def(&c.MaxAttachments, 16)
	def(&c.MaxSessions, 32)
	def(&c.MaxReceiving, 8)
	def(&c.CommandTimeoutSeconds, 60)
	def(&c.DataTimeoutSeconds, 300)
	if c.Schema != 1 || len(c.Domain) > 253 || !domainName.MatchString(c.Domain) || len(c.Routes) < 1 || len(c.Routes) > 64 ||
		c.MaxMessageBytes < 1<<10 || c.MaxMessageBytes > 64<<20 || c.MaxAttachments < 1 || c.MaxAttachments > 64 ||
		c.MaxSessions < 1 || c.MaxSessions > 1024 || c.MaxReceiving < 1 || c.MaxReceiving > 64 ||
		c.CommandTimeoutSeconds < 5 || c.CommandTimeoutSeconds > 600 || c.DataTimeoutSeconds < 10 || c.DataTimeoutSeconds > 1800 {
		return nil, ErrConfiguration
	}
	if c.SecureMail != nil && !c.SecureMail.valid(c.Domain) {
		return nil, ErrConfiguration
	}
	if a := c.AS1Reconcile; a != nil && (!store.ValidID(a.Tenant) || !store.ValidID(a.Partner) || !secure.ValidAS2CertificateReference(a.CredentialReference)) {
		return nil, ErrConfiguration
	}
	seen := map[string]bool{}
	for _, r := range c.Routes {
		dir, err := vpath.Canonical(r.Directory)
		if !routeName.MatchString(r.Name) || seen[r.Name] || err != nil || dir != r.Directory || dir == "/" || vpath.ControlPath(dir) || len(dir) > 512 || (r.AS1 != nil && !r.AS1.valid()) {
			return nil, ErrConfiguration
		}
		seen[r.Name] = true
	}
	return &c, nil
}

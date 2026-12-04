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
	"regexp"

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
	// MaxSessions bounds open connections; MaxReceiving bounds messages being
	// read and stored at once (each holds up to MaxMessageBytes in memory).
	MaxSessions           int `json:"max_sessions,omitempty"`
	MaxReceiving          int `json:"max_receiving,omitempty"`
	CommandTimeoutSeconds int `json:"command_timeout_seconds,omitempty"`
	DataTimeoutSeconds    int `json:"data_timeout_seconds,omitempty"`
	// AS1Reconcile names the delivery operator credential the mail drop uses
	// to complete a sent AS1 delivery as soon as the partner's receipt for it
	// is filed. Without it, an operator or scheduler runs reconcile.
	AS1Reconcile *ReconcileCredential `json:"as1_reconcile,omitempty"`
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
	def(&c.MaxReceiving, 2)
	def(&c.CommandTimeoutSeconds, 60)
	def(&c.DataTimeoutSeconds, 300)
	if c.Schema != 1 || len(c.Domain) > 253 || !domainName.MatchString(c.Domain) || len(c.Routes) < 1 || len(c.Routes) > 64 ||
		c.MaxMessageBytes < 1<<10 || c.MaxMessageBytes > 64<<20 || c.MaxAttachments < 1 || c.MaxAttachments > 64 ||
		c.MaxSessions < 1 || c.MaxSessions > 1024 || c.MaxReceiving < 1 || c.MaxReceiving > 16 ||
		c.CommandTimeoutSeconds < 5 || c.CommandTimeoutSeconds > 600 || c.DataTimeoutSeconds < 10 || c.DataTimeoutSeconds > 1800 {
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

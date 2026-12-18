package store

import (
	"context"
	"errors"
	"math"
	"regexp"
	"strconv"
	"strings"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/jackc/pgx/v5"
)

// Partner branding (151_partner_branding.sql): the name, accent colour,
// welcome line and optional logo a partner's pages show. Its account
// manager sets it one revision at a time; anyone holding a link into the
// partner may read it, because a sign on the door is meant to be seen.

var (
	ErrBrandingInput    = errors.New("invalid partner branding")
	ErrBrandingNotSet   = errors.New("this partner has no branding")
	ErrBrandingContrast = errors.New("the accent colour is too light for white button text")
)

const (
	BrandingMaxName    = 64
	BrandingMaxMessage = 500
	// BrandingMinContrast is WCAG 2.2 AA for normal text: white text on the
	// accent colour must reach it.
	BrandingMinContrast = 4.5
)

var accentPattern = regexp.MustCompile(`^#[0-9a-f]{6}$`)

type BrandingInput struct {
	ExpectedRevision int64  `json:"expected_revision"`
	DisplayName      string `json:"display_name"`
	Accent           string `json:"accent"`
	Message          string `json:"message"`
	// Logo is a PNG the caller already decoded and re-encoded; nil with
	// KeepLogo keeps the current logo, nil without it removes the logo.
	Logo     []byte `json:"-"`
	KeepLogo bool   `json:"keep_logo"`
}

type Branding struct {
	DisplayName string    `json:"display_name"`
	Accent      string    `json:"accent"`
	Message     string    `json:"message"`
	LogoSHA256  *string   `json:"logo_sha256"`
	Revision    int64     `json:"revision"`
	ChangedBy   string    `json:"changed_by"`
	ChangedAt   time.Time `json:"changed_at"`
}

// PublicBranding is what a link page shows: never who changed it or when.
type PublicBranding struct {
	DisplayName string  `json:"display_name"`
	Accent      string  `json:"accent"`
	Message     string  `json:"message"`
	LogoSHA256  *string `json:"logo_sha256"`
}

// AccentContrast is the WCAG contrast ratio of white text on the accent.
func AccentContrast(accent string) float64 {
	if !accentPattern.MatchString(accent) {
		return 0
	}
	channel := func(i int) float64 {
		v, _ := strconv.ParseUint(accent[i:i+2], 16, 8)
		c := float64(v) / 255
		if c <= 0.04045 {
			return c / 12.92
		}
		return math.Pow((c+0.055)/1.055, 2.4)
	}
	luminance := 0.2126*channel(1) + 0.7152*channel(3) + 0.0722*channel(5)
	return 1.05 / (luminance + 0.05)
}

// ValidBrandingInput checks branding the way saving it would.
func ValidBrandingInput(in BrandingInput) error { return validBranding(in) }

func validBranding(in BrandingInput) error {
	if in.ExpectedRevision < 0 || !validGuestLabel(in.DisplayName) || !validFormText(in.DisplayName, BrandingMaxName, false) ||
		!accentPattern.MatchString(in.Accent) || !validFormText(in.Message, BrandingMaxMessage, true) ||
		(in.Logo != nil && (in.KeepLogo || len(in.Logo) < 8 || len(in.Logo) > 128<<10)) {
		return ErrBrandingInput
	}
	if AccentContrast(in.Accent) < BrandingMinContrast {
		return ErrBrandingContrast
	}
	return nil
}

func scanBranding(row pgx.Row) (*Branding, error) {
	var b Branding
	err := row.Scan(&b.DisplayName, &b.Accent, &b.Message, &b.LogoSHA256, &b.Revision, &b.ChangedBy, &b.ChangedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrBrandingNotSet
	}
	if err != nil {
		return nil, err
	}
	b.ChangedAt = b.ChangedAt.UTC()
	return &b, nil
}

const brandingColumns = `b.display_name,b.accent,b.message,b.logo_sha256,b.revision,b.changed_by::text,e.happened_at
 FROM partner_branding b JOIN events e ON (e.tenant_id,e.partner_id,e.event_id)=(b.tenant_id,b.partner_id,b.changed_event_id)`

// Branding returns the partner's current branding to any signed-in account.
func (s *Store) Branding(ctx context.Context, scope Scope) (*Branding, error) {
	t, err := s.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	b, err := scanBranding(t.Tx.QueryRow(ctx, `SELECT `+brandingColumns))
	if err != nil {
		return nil, err
	}
	return b, t.Tx.Commit(ctx)
}

// SetBranding replaces the partner's branding if expected is its current
// revision (0 when none is set). It needs an account manager. A retry after
// a lost reply meets a newer revision and is refused; reading the current
// branding shows whether the change landed.
func (s *Store) SetBranding(ctx context.Context, scope Scope, in BrandingInput) (*Branding, error) {
	if err := validBranding(in); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	t, err := s.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	if err = t.requireAccountManager(); err != nil {
		return nil, err
	}
	var current int64
	var logo []byte
	var logoDigest *string
	err = t.Tx.QueryRow(ctx, `SELECT revision,logo,logo_sha256 FROM partner_branding FOR UPDATE`).Scan(&current, &logo, &logoDigest)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}
	if current != in.ExpectedRevision {
		return nil, ErrRevision
	}
	switch {
	case in.Logo != nil:
		logo = in.Logo
		digest := secure.Digest(logo)
		logoDigest = &digest
	case !in.KeepLogo:
		logo, logoDigest = nil, nil
	}
	next := current + 1
	event, err := t.Append(ctx, "PartnerBrandingChanged", t.Scope.Partner, map[string]any{"display_name": in.DisplayName, "accent": in.Accent,
		"message": in.Message, "logo_sha256": logoDigest, "revision": next})
	if err != nil {
		return nil, err
	}
	if current == 0 {
		_, err = t.Tx.Exec(ctx, `INSERT INTO partner_branding(tenant_id,partner_id,display_name,accent,message,logo,logo_sha256,revision,changed_by,changed_event_id) VALUES($1,$2,$3,$4,$5,$6,$7,1,$8,$9)`,
			t.Scope.Tenant, t.Scope.Partner, in.DisplayName, in.Accent, in.Message, logo, logoDigest, t.Actor, event)
	} else {
		_, err = t.Tx.Exec(ctx, `UPDATE partner_branding SET display_name=$1,accent=$2,message=$3,logo=$4,logo_sha256=$5,revision=$6,changed_by=$7,changed_event_id=$8`,
			in.DisplayName, in.Accent, in.Message, logo, logoDigest, next, t.Actor, event)
	}
	if err != nil {
		return nil, err
	}
	b, err := scanBranding(t.Tx.QueryRow(ctx, `SELECT `+brandingColumns))
	if err != nil {
		return nil, err
	}
	return b, t.Tx.Commit(ctx)
}

// PublicBranding reads a partner's branding with only its tenant and
// partner, for a link page before anyone signs in.
func (s *Store) PublicBranding(ctx context.Context, tenant, partner string) (*PublicBranding, error) {
	if !ValidID(tenant) || !ValidID(partner) {
		return nil, ErrBrandingNotSet
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	tx, err := s.scopedTransaction(ctx, Scope{Tenant: strings.ToLower(tenant), Partner: strings.ToLower(partner)}, pgx.TxOptions{AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	var b PublicBranding
	err = tx.QueryRow(ctx, `SELECT display_name,accent,message,logo_sha256 FROM partner_branding`).Scan(&b.DisplayName, &b.Accent, &b.Message, &b.LogoSHA256)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrBrandingNotSet
	}
	if err != nil {
		return nil, err
	}
	return &b, tx.Commit(ctx)
}

// PublicBrandingLogo returns the partner's logo bytes and their SHA-256.
func (s *Store) PublicBrandingLogo(ctx context.Context, tenant, partner string) ([]byte, string, error) {
	if !ValidID(tenant) || !ValidID(partner) {
		return nil, "", ErrBrandingNotSet
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	tx, err := s.scopedTransaction(ctx, Scope{Tenant: strings.ToLower(tenant), Partner: strings.ToLower(partner)}, pgx.TxOptions{AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, "", err
	}
	defer tx.Rollback(ctx)
	var logo []byte
	var digest *string
	err = tx.QueryRow(ctx, `SELECT logo,logo_sha256 FROM partner_branding`).Scan(&logo, &digest)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && (logo == nil || digest == nil)) {
		return nil, "", ErrBrandingNotSet
	}
	if err != nil {
		return nil, "", err
	}
	return logo, *digest, tx.Commit(ctx)
}

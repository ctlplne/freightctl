package store

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	secure "github.com/ctlplne/freightctl/internal/crypto"
)

// Emergency access is the building's fire key in a sealed box. When every
// administrator of a partner is locked out (the only manager lost their
// second factor, the identity provider is down, a credential expired),
// someone who holds the database administrator reference, the same
// authority init and restore-hold need, can open a way back in. Breaking
// the seal is loud and the key stops working by itself: the account is an
// ordinary one with an expiry of at most a day, labeled with the reason so
// every account manager sees it in Attention's expiring credentials and in
// the accounts list, and an EmergencyAccessGranted event records the
// reason, permissions and expiry in the partner's audit history. It opens
// an existing partner only; it never creates one. Any account manager can
// revoke it as an ordinary account.
const (
	MinEmergencyAccessLifetime = time.Minute
	MaxEmergencyAccessLifetime = 24 * time.Hour
	emergencyAccessLabel       = "Emergency access: "
)

// DefaultEmergencyPermissions repair access and nothing more: manage
// accounts (reset a second factor, rotate, re-enable or create a manager)
// and read the audit history, with read and list to see what is repaired.
// They move no files, send nothing and approve nothing.
var DefaultEmergencyPermissions = []string{"admin", "accounts_manage", "audit_read", "read", "list"}

// ErrEmergencyAccessInput: the reason, lifetime or permissions are not a
// valid emergency access request.
var ErrEmergencyAccessInput = errors.New("invalid emergency access request: a reason of 1 to 110 bytes of printable text, a lifetime of 1 minute to 24 hours, and known permissions are required")

// EmergencyAccessGrant is what was opened. The credential itself went only
// to the new token file.
type EmergencyAccessGrant struct {
	AccountID   string    `json:"account_id"`
	Label       string    `json:"label"`
	Permissions []string  `json:"permissions"`
	Root        string    `json:"namespace_root"`
	ExpiresAt   time.Time `json:"expires_at"`
	EventID     string    `json:"event_id"`
}

// ValidEmergencyAccess checks a request before anything is written.
func ValidEmergencyAccess(reason string, permissions []string, lifetime time.Duration) bool {
	if lifetime < MinEmergencyAccessLifetime || lifetime > MaxEmergencyAccessLifetime || lifetime%time.Second != 0 {
		return false
	}
	if reason != strings.TrimSpace(reason) || reason == "" || !utf8.ValidString(reason) || len(emergencyAccessLabel+reason) > 128 {
		return false
	}
	for _, r := range reason {
		if unicode.IsControl(r) {
			return false
		}
	}
	if len(permissions) == 0 {
		return false
	}
	seen := map[string]bool{}
	for _, p := range permissions {
		known := false
		for _, allowed := range DefaultPermissions {
			known = known || p == allowed
		}
		if !known || seen[p] {
			return false
		}
		seen[p] = true
	}
	return true
}

// GrantEmergencyAccess opens a time-limited account at an existing
// partner's root through the database administrator reference, for the
// new credential at tokenPath (64 bytes, as freightctl token writes one;
// the emergency-access command writes it and takes it back if this
// fails).
func GrantEmergencyAccess(ctx context.Context, adminPath, tenant, partner, tokenPath, reason string, permissions []string, lifetime time.Duration) (*EmergencyAccessGrant, error) {
	if !ValidID(tenant) || !ValidID(partner) || !ValidEmergencyAccess(reason, permissions, lifetime) {
		return nil, ErrEmergencyAccessInput
	}
	p, err := connect(ctx, adminPath)
	if err != nil {
		return nil, err
	}
	defer p.Close()
	tx, err := p.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	if _, err = tx.Exec(ctx, `SELECT set_config('freightctl.tenant_id',$1,true),set_config('freightctl.partner_id',$2,true)`, tenant, partner); err != nil {
		return nil, err
	}
	var exists bool
	if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM partners WHERE tenant_id=$1 AND partner_id=$2)`, tenant, partner).Scan(&exists); err != nil {
		return nil, err
	}
	if !exists {
		return nil, ErrNotFound
	}
	secret, err := secure.ReadSecret(tokenPath, 64)
	if err != nil {
		return nil, err
	}
	if len(secret.Bytes) != 64 {
		secret.Close()
		return nil, errors.New("the emergency credential must be 64 bytes")
	}
	digest := secure.Digest(secret.Bytes)
	secret.Close()
	var now time.Time
	if err = tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return nil, err
	}
	g := &EmergencyAccessGrant{AccountID: secure.NewID(), Label: emergencyAccessLabel + reason, Permissions: append([]string{}, permissions...), Root: "/",
		ExpiresAt: now.UTC().Add(lifetime).Truncate(time.Microsecond), EventID: secure.NewID()}
	if _, err = tx.Exec(ctx, `INSERT INTO credentials(tenant_id,partner_id,actor_id,token_hash,permissions,namespace_root,account_label,expires_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8)`,
		tenant, partner, g.AccountID, digest, g.Permissions, g.Root, g.Label, g.ExpiresAt); err != nil {
		return nil, errors.New("cannot open emergency access: the account was refused")
	}
	payload, err := json.Marshal(map[string]any{"reason": reason, "permissions": g.Permissions, "namespace_root": g.Root, "expires_at": g.ExpiresAt,
		"granted_through": "database administrator reference"})
	if err != nil {
		return nil, err
	}
	if _, err = tx.Exec(ctx, `INSERT INTO events(tenant_id,partner_id,event_id,actor_id,kind,resource_id,payload) VALUES($1,$2,$3,$4,'EmergencyAccessGranted',$4,$5)`,
		tenant, partner, g.EventID, g.AccountID, payload); err != nil {
		return nil, err
	}
	if err = tx.Commit(ctx); err != nil {
		return nil, err
	}
	return g, nil
}

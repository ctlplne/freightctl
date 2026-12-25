// Package delegation turns a verified outside identity (an OIDC ID token, a
// directory bind) and its group names into a freightctl account. Like a
// building manager cutting keys: the manager can only cut keys for doors it
// can open itself, every key expires, and a person who leaves the group gets
// their lock changed.
package delegation

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"
	"unicode"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/ctlplne/freightctl/internal/vpath"
	"golang.org/x/text/unicode/norm"
)

var (
	ErrRoles         = errors.New("invalid group-to-role delegation")
	ErrNoRole        = errors.New("no delegated role for this person's groups")
	ErrAmbiguousRole = errors.New("groups delegate different namespace roots")
	ErrRevoked       = errors.New("this directory account was revoked by an operator")
)

// Role delegates freightctl permissions under one namespace root to members
// of one outside group. The manager credential must itself hold every
// permission it delegates.
type Role struct {
	Group       string   `json:"group"`
	Permissions []string `json:"permissions"`
	Root        string   `json:"namespace_root"`
}

// ValidateRoles checks and normalizes roles in place: 1 to 64 roles, unique
// exact group names, canonical non-control roots, known unique permissions.
func ValidateRoles(roles []Role) error {
	if len(roles) < 1 || len(roles) > 64 {
		return ErrRoles
	}
	groups := map[string]bool{}
	for i := range roles {
		r := &roles[i]
		root, err := vpath.Canonical(r.Root)
		if r.Group == "" || len(r.Group) > 255 || groups[r.Group] || err != nil || root != r.Root || vpath.ControlPath(root) ||
			len(r.Permissions) < 1 || len(r.Permissions) > len(store.DefaultPermissions) {
			return ErrRoles
		}
		groups[r.Group] = true
		r.Permissions = slices.Clone(r.Permissions)
		slices.Sort(r.Permissions)
		for j, p := range r.Permissions {
			if !slices.Contains(store.DefaultPermissions, p) || (j > 0 && r.Permissions[j-1] == p) {
				return ErrRoles
			}
		}
	}
	return nil
}

// Delegate returns the union of permissions and the one root granted by the
// roles matching the person's groups. Group names match exactly.
func Delegate(roles []Role, groups []string) ([]string, string, error) {
	var perms []string
	root := ""
	for _, r := range roles {
		if !slices.Contains(groups, r.Group) {
			continue
		}
		if root != "" && root != r.Root {
			return nil, "", ErrAmbiguousRole
		}
		root = r.Root
		for _, p := range r.Permissions {
			if !slices.Contains(perms, p) {
				perms = append(perms, p)
			}
		}
	}
	if root == "" {
		return nil, "", ErrNoRole
	}
	slices.Sort(perms)
	return perms, root, nil
}

// Provisioner runs ordinary account commands as the configured manager.
type Provisioner struct {
	DB       *store.Store
	Manager  store.Scope
	Lifetime time.Duration
	// Kind and Source name the identity system ("oidc" and the issuer,
	// "ldap" and the directory URL) so the same subject in two systems never
	// maps to one account.
	Kind, Source string
	Now          func() time.Time
}

func (p *Provisioner) now() time.Time {
	if p.Now != nil {
		return p.Now()
	}
	return time.Now()
}

// AccountID is stable per identity system, subject, tenant and partner, so
// the same person always maps to the same freightctl account.
func (p *Provisioner) AccountID(subject string) string {
	d := secure.Digest([]byte("freightctl." + p.Kind + ".account.v1\x00" + p.Source + "\x00" + subject + "\x00" + p.Manager.Tenant + "\x00" + p.Manager.Partner))
	return d[:8] + "-" + d[8:12] + "-4" + d[13:16] + "-" + string("89ab"[d[16]%4]) + d[17:20] + "-" + d[20:32]
}

// Label is "<kind> <name>" when the name is printable and short, otherwise
// a digest of the subject, so directory text cannot inject control
// characters into operator views.
func (p *Provisioner) Label(name, subject string) string {
	label := p.Kind + " " + name
	if name == "" || !norm.NFC.IsNormalString(label) || strings.IndexFunc(label, unicode.IsControl) >= 0 || strings.TrimSpace(label) != label || len(label) > 128 {
		label = p.Kind + " subject " + secure.Digest([]byte(subject))[:12]
	}
	return label
}

// Provision creates or refreshes the account with the delegated policy, an
// expiry of now plus the lifetime, and a fresh credential. The key makes one
// sign-in's commands idempotent.
//
// Accounts are created renewable. While the label, permissions and root stay
// the same, a later sign-in renews: a new credential and expiry under the
// same authority revision, so approvals the person gave, schedules and
// reviews they own, exchange endpoints they receive through and offers
// waiting for them carry over, and the database records each browser session
// holding the replaced credential as ended. Records that borrow the exact
// credential rather than the authority (share links, packages, guest
// invitations and secure forms) still end, as they always have. A changed
// delegation updates and rotates instead, which moves the authority revision
// and ends records bound to the old authority. An account created before
// renewal existed becomes renewable at that rotation, so its next unchanged
// sign-in renews.
func (p *Provisioner) Provision(ctx context.Context, subject, label string, perms []string, root, key string) (*secure.Secret, string, error) {
	return p.ProvisionUntil(ctx, subject, label, perms, root, key, p.now().Add(p.Lifetime))
}

// ProvisionUntil is Provision with an explicit expiry, truncated down to the
// second. An agent's token exchange passes the provider token's own expiry
// when it comes first, so the account never outlives the token it was
// exchanged for.
func (p *Provisioner) ProvisionUntil(ctx context.Context, subject, label string, perms []string, root, key string, until time.Time) (*secure.Secret, string, error) {
	id := p.AccountID(subject)
	credential, hash, err := secure.NewAccountCredential()
	if err != nil {
		return nil, "", err
	}
	expires := until.UTC().Truncate(time.Second)
	policy := &store.AccountPolicy{Label: label, Permissions: perms, Root: root, ExpiresAt: &expires}
	fail := func(err error) (*secure.Secret, string, error) {
		credential.Close()
		return nil, "", err
	}
	account, err := p.DB.Account(ctx, p.Manager, id)
	switch {
	case errors.Is(err, store.ErrNotFound):
		if _, err = p.DB.ChangeAccount(ctx, p.Manager, key+":create", store.AccountCommand{Operation: "create", ID: id, CredentialHash: hash, Policy: policy, Renewable: true}); err != nil {
			return fail(err)
		}
	case err != nil:
		return fail(err)
	case account.State == "revoked":
		return fail(ErrRevoked)
	case account.Renewable && account.Label == label && slices.Equal(account.Permissions, perms) && account.Root == root:
		if _, err = p.DB.ChangeAccount(ctx, p.Manager, key+":renew", store.AccountCommand{Operation: "renew", ID: id, ExpectedRevision: account.Revision, CredentialHash: hash, Policy: policy}); err != nil {
			return fail(err)
		}
	default:
		updated, err := p.DB.ChangeAccount(ctx, p.Manager, key+":update", store.AccountCommand{Operation: "update", ID: id, ExpectedRevision: account.Revision, Policy: policy})
		if err != nil {
			return fail(err)
		}
		if updated.Account.Renewable {
			// The update moved the authority. Renewing under it, and not
			// rotating, records this as a sign-in, so that the partner's link
			// rule covers what the person hands out from now on.
			if _, err = p.DB.ChangeAccount(ctx, p.Manager, key+":renew", store.AccountCommand{Operation: "renew", ID: id, ExpectedRevision: updated.Account.Revision, CredentialHash: hash, Policy: policy}); err != nil {
				return fail(err)
			}
			return credential, id, nil
		}
		if _, err = p.DB.ChangeAccount(ctx, p.Manager, key+":rotate", store.AccountCommand{Operation: "rotate", ID: id, ExpectedRevision: updated.Account.Revision, CredentialHash: hash, Renewable: true}); err != nil {
			return fail(err)
		}
	}
	return credential, id, nil
}

// Disable rotates an existing account to a credential nobody holds when the
// person no longer has a delegated role: any open session ends at its next
// request, and so does everything they handed out, even if their credential
// had run out and only the partner's link rule kept it alive. Re-adding the
// group restores access at the next sign-in.
func (p *Provisioner) Disable(ctx context.Context, subject, key string) {
	account, err := p.DB.Account(ctx, p.Manager, p.AccountID(subject))
	if err != nil || (account.State != "active" && account.SignedInAt == nil) {
		return
	}
	nobody, hash, err := secure.NewAccountCredential()
	if err != nil {
		return
	}
	nobody.Close()
	_, _ = p.DB.ChangeAccount(ctx, p.Manager, key+":disable", store.AccountCommand{Operation: "rotate", ID: account.ID, ExpectedRevision: account.Revision, CredentialHash: hash})
}

// ManagerScope reads a 64-character manager credential reference and returns
// the scope its commands run under.
func ManagerScope(tenant, partner, reference string) (store.Scope, error) {
	manager, err := secure.ReadSecret(reference, 64)
	if err != nil || len(manager.Bytes) != 64 {
		if manager != nil {
			manager.Close()
		}
		return store.Scope{}, ErrRoles
	}
	defer manager.Close()
	return store.Scope{Tenant: tenant, Partner: partner, TokenHash: secure.Digest(manager.Bytes)}, nil
}

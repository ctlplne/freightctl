package store

import (
	"context"
	"errors"
	"regexp"
	"strings"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/jackc/pgx/v5"
)

var sftpAliasPattern = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.@-]{0,63}$`)

// ValidSFTPLoginAlias reports whether a name can be an SFTP login alias: a
// plain username that cannot be mistaken for a tenant.partner.actor login.
func ValidSFTPLoginAlias(alias string) bool {
	return sftpAliasPattern.MatchString(alias) && !uuidPattern.MatchString(strings.SplitN(alias, ".", 2)[0])
}

// SetSFTPLoginAlias names the login an account keeps using after a
// migration. Setting the same alias for the same account again changes
// nothing; another account's alias, or a second alias, is a conflict.
func (s *Store) SetSFTPLoginAlias(ctx context.Context, scope Scope, alias, accountID string) error {
	if !ValidSFTPLoginAlias(alias) || !ValidID(accountID) {
		return ErrAccountInput
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	t, err := s.Begin(ctx, scope)
	if err != nil {
		return err
	}
	defer t.Tx.Rollback(ctx)
	if err = t.Reauthorize(ctx); err != nil {
		return err
	}
	if !t.Has("accounts_manage") && !t.Has("admin") {
		return ErrForbidden
	}
	var actor string
	err = t.Tx.QueryRow(ctx, `SELECT actor_id::text FROM sftp_login_aliases WHERE alias=$1 OR actor_id=$2`, alias, accountID).Scan(&actor)
	switch {
	case err == nil && actor == accountID:
		var current string
		if err = t.Tx.QueryRow(ctx, `SELECT alias FROM sftp_login_aliases WHERE actor_id=$1`, accountID).Scan(&current); err != nil {
			return err
		}
		if current != alias {
			return ErrConflict
		}
		return t.Tx.Commit(ctx)
	case err == nil:
		return ErrConflict
	case !errors.Is(err, pgx.ErrNoRows):
		return err
	}
	event, err := t.Append(ctx, "SFTPLoginAliasSet", accountID, map[string]string{"alias": alias, "account_id": accountID})
	if err != nil {
		return err
	}
	if _, err = t.Tx.Exec(ctx, `INSERT INTO sftp_login_aliases(tenant_id,partner_id,actor_id,alias,set_event_id) VALUES($1,$2,$3,$4,$5)`,
		t.Scope.Tenant, t.Scope.Partner, accountID, alias, event); err != nil {
		return constraintError(err)
	}
	return t.Tx.Commit(ctx)
}

// resolveSFTPLoginAlias finds the account an alias names within one tenant
// and partner, before any credential is known.
func (s *Store) resolveSFTPLoginAlias(ctx context.Context, tenant, partner, alias string) (string, error) {
	if !ValidSFTPLoginAlias(alias) {
		return "", ErrUnauthorized
	}
	tx, err := s.Pool.BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
	if err != nil {
		return "", err
	}
	defer tx.Rollback(ctx)
	if _, err = tx.Exec(ctx, `SELECT set_config('freightctl.tenant_id',$1,true),set_config('freightctl.partner_id',$2,true)`, tenant, partner); err != nil {
		return "", err
	}
	var actor string
	if err = tx.QueryRow(ctx, `SELECT actor_id::text FROM sftp_login_aliases WHERE alias=$1`, alias).Scan(&actor); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return "", ErrUnauthorized
		}
		return "", err
	}
	return actor, tx.Commit(ctx)
}

// AllowSSHKeyWithAliases is AllowSSHKey for a listener configured for one
// tenant and partner: a plain username is resolved there as an alias, and
// the account's own registered key must still verify. A full
// tenant.partner.actor login works as before.
func (s *Store) AllowSSHKeyWithAliases(tenant, partner string) func(context.Context, string, secure.SSHPublic) (secure.SSHPrincipal, error) {
	return func(ctx context.Context, username string, public secure.SSHPublic) (secure.SSHPrincipal, error) {
		if strings.Count(username, ".") == 2 && ValidID(strings.SplitN(username, ".", 2)[0]) {
			return s.AllowSSHKey(ctx, username, public)
		}
		actor, err := s.resolveSFTPLoginAlias(ctx, tenant, partner, username)
		if err != nil {
			return secure.SSHPrincipal{}, ErrUnauthorized
		}
		return s.AllowSSHKey(ctx, tenant+"."+partner+"."+actor, public)
	}
}

// SFTPLoginAlias is one account's short SFTP login name.
type SFTPLoginAlias struct {
	AccountID string    `json:"account_id"`
	Alias     string    `json:"alias"`
	SetAt     time.Time `json:"set_at"`
}

type SFTPLoginAliasPage struct {
	Aliases []SFTPLoginAlias `json:"aliases"`
	Next    string           `json:"next,omitempty"`
}

// SFTPLoginAliases lists the partner's SFTP login aliases in name order,
// up to limit (1 to 200) after the alias named by after. Only account
// managers may read them.
func (s *Store) SFTPLoginAliases(ctx context.Context, scope Scope, after string, limit int) (*SFTPLoginAliasPage, error) {
	if limit < 1 || limit > 200 || (after != "" && !ValidSFTPLoginAlias(after)) {
		return nil, ErrAccountInput
	}
	t, err := s.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	if !t.Has("accounts_manage") && !t.Has("admin") {
		return nil, ErrForbidden
	}
	rows, err := t.Tx.Query(ctx, `SELECT actor_id::text,alias,created_at FROM sftp_login_aliases WHERE alias>$1 ORDER BY alias LIMIT $2`, after, limit+1)
	if err != nil {
		return nil, err
	}
	page := &SFTPLoginAliasPage{Aliases: []SFTPLoginAlias{}}
	for rows.Next() {
		var a SFTPLoginAlias
		if err = rows.Scan(&a.AccountID, &a.Alias, &a.SetAt); err != nil {
			rows.Close()
			return nil, err
		}
		a.SetAt = a.SetAt.UTC()
		page.Aliases = append(page.Aliases, a)
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		return nil, err
	}
	if len(page.Aliases) > limit {
		page.Aliases = page.Aliases[:limit]
		page.Next = page.Aliases[limit-1].Alias
	}
	return page, t.Tx.Commit(ctx)
}

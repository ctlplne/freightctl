package store

import (
	"context"
	"errors"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/jackc/pgx/v5"
)

// AccountNotice is where an account's stop notice goes: one mail address,
// or none, with the revision a change must name (migration 167).
type AccountNotice struct {
	AccountID string `json:"account_id"`
	Address   string `json:"address,omitempty"`
	Revision  int64  `json:"revision"`
}

// AccountNoticeCommand sets or (with an empty address) clears an account's
// notice address. ExpectedRevision is 0 for an account that never had one,
// otherwise the revision read last.
type AccountNoticeCommand struct {
	AccountID        string `json:"account_id"`
	Address          string `json:"address"`
	ExpectedRevision int64  `json:"expected_revision"`
}

type AccountNoticeResult struct {
	Notice   AccountNotice `json:"notice"`
	Replayed bool          `json:"replayed"`
}

var ErrNoticeInput = errors.New("invalid account notice address")

// noticeAllowed lets an account manager reach any account's notice address
// and every account its own.
func (t *Transaction) noticeAllowed(account string) error {
	if t.requireAccountManager() == nil || account == t.Actor {
		return nil
	}
	return ErrForbidden
}

// AccountNoticeAddress reads an account's notice address: an account
// manager any account's, an account its own. An account with none answers
// revision 0.
func (s *Store) AccountNoticeAddress(ctx context.Context, scope Scope, account string) (*AccountNotice, error) {
	if !ValidID(account) {
		return nil, ErrNoticeInput
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	t, err := s.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	if err = t.noticeAllowed(account); err != nil {
		return nil, err
	}
	n, err := t.accountNotice(ctx, account, false)
	if err != nil {
		return nil, err
	}
	if err = t.Reauthorize(ctx); err != nil {
		return nil, err
	}
	return n, t.Tx.Commit(ctx)
}

func (t *Transaction) accountNotice(ctx context.Context, account string, lock bool) (*AccountNotice, error) {
	var known bool
	if err := t.Tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM credentials WHERE actor_id=$1)`, account).Scan(&known); err != nil {
		return nil, err
	}
	if !known {
		return nil, ErrNotFound
	}
	n := &AccountNotice{AccountID: account}
	var address *string
	query := `SELECT address,revision FROM account_notice_addresses WHERE actor_id=$1`
	if lock {
		query += ` FOR UPDATE`
	}
	err := t.Tx.QueryRow(ctx, query, account).Scan(&address, &n.Revision)
	if errors.Is(err, pgx.ErrNoRows) {
		return n, nil
	}
	if err != nil {
		return nil, err
	}
	if address != nil {
		n.Address = *address
	}
	return n, nil
}

// SetAccountNoticeAddress sets or clears an account's notice address, as an
// account manager or as that account. The change names the revision it
// replaces; repeating the change that made the current revision answers it
// again. The event carries only the address's SHA-256.
func (s *Store) SetAccountNoticeAddress(ctx context.Context, scope Scope, c AccountNoticeCommand) (*AccountNoticeResult, error) {
	if !ValidID(c.AccountID) || c.ExpectedRevision < 0 || (c.Address == "" && c.ExpectedRevision == 0) ||
		(c.Address != "" && (len(c.Address) > 254 || !notificationMailAddress.MatchString(c.Address))) {
		return nil, ErrNoticeInput
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	t, err := s.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	if err = t.noticeAllowed(c.AccountID); err != nil {
		return nil, err
	}
	current, err := t.accountNotice(ctx, c.AccountID, true)
	if err != nil {
		return nil, err
	}
	if current.Revision == c.ExpectedRevision+1 && current.Address == c.Address {
		return &AccountNoticeResult{Notice: *current, Replayed: true}, t.Tx.Commit(ctx)
	}
	if current.Revision != c.ExpectedRevision {
		return nil, ErrRevision
	}
	next := AccountNotice{AccountID: c.AccountID, Address: c.Address, Revision: c.ExpectedRevision + 1}
	var digest *string
	var stored *string
	if c.Address != "" {
		d := secure.Digest([]byte(c.Address))
		digest, stored = &d, &c.Address
	}
	event, err := t.Append(ctx, "AccountNoticeAddressChanged", c.AccountID, map[string]any{"account_id": c.AccountID, "address_sha256": digest, "revision": next.Revision})
	if err != nil {
		return nil, err
	}
	if next.Revision == 1 {
		_, err = t.Tx.Exec(ctx, `INSERT INTO account_notice_addresses(tenant_id,partner_id,actor_id,address,revision,changed_by,changed_event_id) VALUES($1,$2,$3,$4,1,$5,$6)`,
			t.Scope.Tenant, t.Scope.Partner, c.AccountID, stored, t.Actor, event)
	} else {
		_, err = t.Tx.Exec(ctx, `UPDATE account_notice_addresses SET address=$2,revision=$3,changed_by=$4,changed_event_id=$5 WHERE actor_id=$1`,
			c.AccountID, stored, next.Revision, t.Actor, event)
	}
	if err != nil {
		return nil, err
	}
	if err = t.Reauthorize(ctx); err != nil {
		return nil, err
	}
	return &AccountNoticeResult{Notice: next}, t.Tx.Commit(ctx)
}

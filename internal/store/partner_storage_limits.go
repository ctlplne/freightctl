package store

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/jackc/pgx/v5"
)

// PartnerStorageCommand limits what one partner of the tenant may store. A
// number that is missing means no limit of that kind, and without either the
// partner has none. ExpectedRevision is the limit this one replaces, 0 if
// the partner never had one.
type PartnerStorageCommand struct {
	ExpectedRevision int64  `json:"expected_revision"`
	MaxBytes         *int64 `json:"max_bytes,omitempty"`
	MaxObjects       *int64 `json:"max_objects,omitempty"`
}

// PartnerStorageLimit is one such decision, and whose it was.
type PartnerStorageLimit struct {
	Revision   int64     `json:"revision"`
	MaxBytes   *int64    `json:"max_bytes,omitempty"`
	MaxObjects *int64    `json:"max_objects,omitempty"`
	SetBy      string    `json:"set_by"`
	SetAt      time.Time `json:"set_at"`
	Replayed   bool      `json:"replayed,omitempty"`
}

// PartnerStorageEntry is a partner of the tenant with its latest limit, nil
// if it never had one.
type PartnerStorageEntry struct {
	ID, Label string
	Limit     *PartnerStorageLimit
}

var ErrPartnerStorageInput = errors.New("a partner's storage limit needs a partner UUID, a request key, the revision it replaces, and numbers of 1 or more")

// mostStorage is the largest number that every JSON reader keeps exact.
const mostStorage = 1<<53 - 1

const partnerStorageColumns = `revision,max_bytes,max_objects,actor_id::text,set_at`

func scanPartnerStorageLimit(row pgx.Row) (*PartnerStorageLimit, error) {
	l := &PartnerStorageLimit{}
	if err := row.Scan(&l.Revision, &l.MaxBytes, &l.MaxObjects, &l.SetBy, &l.SetAt); err != nil {
		return nil, err
	}
	l.SetAt = l.SetAt.UTC()
	return l, nil
}

// ValidPartnerStorageCommand checks the numbers as saving them would.
func ValidPartnerStorageCommand(c PartnerStorageCommand) bool {
	allowed := func(n *int64) bool { return n == nil || *n >= 1 && *n <= mostStorage }
	return c.ExpectedRevision >= 0 && allowed(c.MaxBytes) && allowed(c.MaxObjects)
}

// SetPartnerStorageLimit decides how much one partner of the caller's tenant
// may store. Only a tenant administrator may. The same key answers the same
// decision; one that was made knowing an older limit is refused.
func (s *Store) SetPartnerStorageLimit(ctx context.Context, scope Scope, key, target string, c PartnerStorageCommand) (*PartnerStorageLimit, error) {
	if !ValidID(target) || !ValidBrowserOperationKey(key) || !ValidPartnerStorageCommand(c) {
		return nil, ErrPartnerStorageInput
	}
	t, err := s.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	// Nobody's authority over the tenant changes until this ends.
	if _, err = t.Tx.Exec(ctx, `SELECT pg_advisory_xact_lock_shared(hashtextextended($1,0))`, t.Scope.Tenant+":partner-directory"); err != nil {
		return nil, err
	}
	if _, err = t.tenantAdministrator(ctx); err != nil {
		return nil, err
	}
	if _, err = t.Tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, t.Scope.Tenant+":"+target+":storage-limit"); err != nil {
		return nil, err
	}
	meaning, err := json.Marshal(struct {
		Partner string `json:"partner_id"`
		PartnerStorageCommand
	}{target, c})
	if err != nil {
		return nil, err
	}
	hash, previous := secure.Digest(meaning), ""
	prior := &PartnerStorageLimit{Replayed: true}
	err = t.Tx.QueryRow(ctx, `SELECT request_hash,`+partnerStorageColumns+` FROM partner_storage_limits WHERE partner_id=$1 AND actor_id=$2 AND request_key=$3`,
		t.Scope.Partner, t.Actor, key).Scan(&previous, &prior.Revision, &prior.MaxBytes, &prior.MaxObjects, &prior.SetBy, &prior.SetAt)
	if err == nil {
		if previous != hash {
			return nil, ErrConflict
		}
		prior.SetAt = prior.SetAt.UTC()
		if err = t.Reauthorize(ctx); err != nil {
			return nil, err
		}
		return prior, t.Tx.Commit(ctx)
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}
	var known bool
	var revision int64
	if err = t.Tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM partners WHERE partner_id=$1),
		coalesce((SELECT max(revision) FROM partner_storage_limits WHERE target_partner_id=$1),0)`, target).Scan(&known, &revision); err != nil {
		return nil, err
	}
	if !known {
		return nil, ErrNotFound
	}
	if revision != c.ExpectedRevision {
		return nil, ErrRevision
	}
	event, err := t.Append(ctx, "PartnerStorageLimitSet", target, map[string]any{"partner_id": target, "revision": revision + 1,
		"max_bytes": c.MaxBytes, "max_objects": c.MaxObjects, "request_key": key, "request_hash": hash})
	if err != nil {
		return nil, err
	}
	limit, err := scanPartnerStorageLimit(t.Tx.QueryRow(ctx, `INSERT INTO partner_storage_limits(tenant_id,target_partner_id,revision,max_bytes,max_objects,partner_id,actor_id,event_id,request_key,request_hash,set_at)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,clock_timestamp()) RETURNING `+partnerStorageColumns,
		t.Scope.Tenant, target, revision+1, c.MaxBytes, c.MaxObjects, t.Scope.Partner, t.Actor, event, key, hash))
	if err != nil {
		return nil, constraintError(err)
	}
	if err = t.Reauthorize(ctx); err != nil {
		return nil, err
	}
	return limit, t.Tx.Commit(ctx)
}

// PartnerStorageLimitForExport is a partner's latest limit, for a portable
// export, with the same authority as seeing it: a tenant administrator's.
func (t *Transaction) PartnerStorageLimitForExport(ctx context.Context, target string) (*PartnerStorageLimit, error) {
	if _, err := t.tenantAdministrator(ctx); err != nil {
		return nil, err
	}
	limit, err := scanPartnerStorageLimit(t.Tx.QueryRow(ctx, `SELECT `+partnerStorageColumns+` FROM partner_storage_limits
		WHERE target_partner_id=$1 ORDER BY revision DESC LIMIT 1`, target))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	return limit, err
}

// PartnerStorageLimits lists the tenant's partners, by ID after the one
// given, each with its latest limit. next names the last one if there are
// more. Only a tenant administrator may ask.
func (s *Store) PartnerStorageLimits(ctx context.Context, scope Scope, after string, limit int) (entries []PartnerStorageEntry, next string, err error) {
	if after != "" && !ValidID(after) || limit < 1 || limit > 100 {
		return nil, "", ErrPartnerStorageInput
	}
	t, err := s.Begin(ctx, scope)
	if err != nil {
		return nil, "", err
	}
	defer t.Tx.Rollback(ctx)
	if _, err = t.tenantAdministrator(ctx); err != nil {
		return nil, "", err
	}
	rows, err := t.Tx.Query(ctx, `SELECT p.partner_id::text,coalesce(r.result->>'label',''),l.revision,l.max_bytes,l.max_objects,l.actor_id::text,l.set_at
		FROM partners p LEFT JOIN partner_registrations r ON r.tenant_id=p.tenant_id AND r.target_partner_id=p.partner_id
		LEFT JOIN LATERAL (SELECT * FROM partner_storage_limits x WHERE x.tenant_id=p.tenant_id AND x.target_partner_id=p.partner_id ORDER BY x.revision DESC LIMIT 1) l ON true
		WHERE ($1='' OR p.partner_id>nullif($1,'')::uuid) ORDER BY p.partner_id LIMIT $2`, after, limit+1)
	if err != nil {
		return nil, "", err
	}
	entries, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (e PartnerStorageEntry, err error) {
		var revision, bytes, objects *int64
		var by *string
		var at *time.Time
		if err = row.Scan(&e.ID, &e.Label, &revision, &bytes, &objects, &by, &at); err == nil && revision != nil {
			e.Limit = &PartnerStorageLimit{Revision: *revision, MaxBytes: bytes, MaxObjects: objects, SetBy: *by, SetAt: at.UTC()}
		}
		return e, err
	})
	if err != nil {
		return nil, "", err
	}
	if len(entries) > limit {
		entries, next = entries[:limit], entries[limit-1].ID
	}
	if err = t.Reauthorize(ctx); err != nil {
		return nil, "", err
	}
	return entries, next, t.Tx.Commit(ctx)
}

// PartnerLabels gives the names of these partners of the caller's tenant, as
// far as they have one. Only a tenant administrator may ask.
func (s *Store) PartnerLabels(ctx context.Context, scope Scope, partners []string) (map[string]string, error) {
	t, err := s.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	if _, err = t.tenantAdministrator(ctx); err != nil {
		return nil, err
	}
	rows, err := t.Tx.Query(ctx, `SELECT target_partner_id::text,coalesce(result->>'label','') FROM partner_registrations WHERE target_partner_id=ANY($1::uuid[])`, partners)
	if err != nil {
		return nil, err
	}
	labels := map[string]string{}
	var id, label string
	if _, err = pgx.ForEachRow(rows, []any{&id, &label}, func() error {
		labels[id] = label
		return nil
	}); err != nil {
		return nil, err
	}
	return labels, t.Tx.Commit(ctx)
}

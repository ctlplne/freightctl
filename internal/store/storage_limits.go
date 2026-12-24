package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// StorageLimit is how much one tenant may store, instead of what the
// server's general rule gives every tenant. A number that is missing leaves
// the general rule in force for it. With a partner it is what that partner of
// the tenant may store, and with Every what each of them may that has
// no limit of its own (partner_storage_limits.go).
type StorageLimit struct {
	Tenant     string    `json:"tenant_id"`
	Partner    string    `json:"partner_id,omitempty"`
	Every      bool      `json:"every_partner,omitempty"`
	Revision   int64     `json:"revision"`
	MaxBytes   *int64    `json:"max_bytes"`
	MaxObjects *int64    `json:"max_objects"`
	SetBy      string    `json:"set_by"`
	SetAt      time.Time `json:"set_at"`
}

var ErrStorageLimitInput = errors.New("a storage limit needs a tenant UUID and at least one number of 1 or more")

// administrator begins a transaction of whoever administers the database,
// which no server does.
func administrator(ctx context.Context, adminPath string, do func(pgx.Tx) error) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	p, err := connect(ctx, adminPath)
	if err != nil {
		return err
	}
	defer p.Close()
	return pgx.BeginFunc(ctx, p, func(tx pgx.Tx) error {
		var allowed bool
		if err := tx.QueryRow(ctx, `SELECT rolsuper OR rolbypassrls FROM pg_roles WHERE rolname=current_user`).Scan(&allowed); err != nil {
			return err
		}
		if !allowed {
			return ErrForbidden
		}
		return do(tx)
	})
}

const storageLimitColumns = `tenant_id,revision,max_bytes,max_objects,set_by,set_at`

func scanStorageLimit(row pgx.CollectableRow) (l StorageLimit, err error) {
	err = row.Scan(&l.Tenant, &l.Revision, &l.MaxBytes, &l.MaxObjects, &l.SetBy, &l.SetAt)
	return l, err
}

// SetStorageLimit gives a tenant a limit of its own, or with neither number
// takes it back. A limit that is set already is not set again.
func SetStorageLimit(ctx context.Context, adminPath, tenant string, bytes, objects *int64) (limit *StorageLimit, err error) {
	if !ValidID(tenant) || bytes != nil && *bytes < 1 || objects != nil && *objects < 1 {
		return nil, ErrStorageLimitInput
	}
	same := func(a, b *int64) bool { return a == nil && b == nil || a != nil && b != nil && *a == *b }
	err = administrator(ctx, adminPath, func(tx pgx.Tx) error {
		var known bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM tenants WHERE tenant_id=$1) FROM pg_advisory_xact_lock(hashtextextended($2,0))`,
			tenant, tenant+":storage-limit").Scan(&known); err != nil {
			return err
		}
		if !known {
			return ErrNotFound
		}
		// One statement of its own, so that it sees what the last holder of
		// the lock committed.
		rows, err := tx.Query(ctx, `SELECT `+storageLimitColumns+` FROM tenant_storage_limits WHERE tenant_id=$1 ORDER BY revision DESC LIMIT 1`, tenant)
		if err != nil {
			return err
		}
		now, err := pgx.CollectOneRow(rows, scanStorageLimit)
		if errors.Is(err, pgx.ErrNoRows) {
			now, err = StorageLimit{Tenant: tenant}, nil
		}
		if err != nil {
			return err
		}
		if same(now.MaxBytes, bytes) && same(now.MaxObjects, objects) {
			limit = &now
			return nil
		}
		rows, err = tx.Query(ctx, `INSERT INTO tenant_storage_limits(tenant_id,revision,max_bytes,max_objects,set_by,set_at)
			VALUES($1,$2,$3,$4,session_user,clock_timestamp()) RETURNING `+storageLimitColumns, tenant, now.Revision+1, bytes, objects)
		if err != nil {
			return err
		}
		made, err := pgx.CollectOneRow(rows, scanStorageLimit)
		limit = &made
		return err
	})
	if err != nil {
		return nil, err
	}
	return limit, nil
}

// StorageLimitHistory lists what a tenant's own limit was, the newest first.
func StorageLimitHistory(ctx context.Context, adminPath, tenant string) (history []StorageLimit, err error) {
	if !ValidID(tenant) {
		return nil, ErrStorageLimitInput
	}
	err = administrator(ctx, adminPath, func(tx pgx.Tx) error {
		var known bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM tenants WHERE tenant_id=$1)`, tenant).Scan(&known); err != nil {
			return err
		}
		if !known {
			return ErrNotFound
		}
		rows, err := tx.Query(ctx, `SELECT `+storageLimitColumns+` FROM tenant_storage_limits WHERE tenant_id=$1 ORDER BY revision DESC LIMIT 1000`, tenant)
		if err != nil {
			return err
		}
		history, err = pgx.CollectRows(rows, scanStorageLimit)
		return err
	})
	return history, err
}

// StorageLimits is what a server needs to know: every tenant and every
// partner that has a limit of its own, and the limit, and each tenant's rule
// for all of its partners. It comes from
// PostgreSQL's isolated reader, because the server's own role sees only one
// tenant at a time.
func (s *Store) StorageLimits(ctx context.Context) ([]StorageLimit, error) {
	var safe bool
	if err := s.Pool.QueryRow(ctx, `SELECT freightctl_limits_reader_safe()`).Scan(&safe); err != nil {
		return nil, err
	}
	if !safe {
		return nil, ErrIsolation
	}
	rows, err := s.Pool.Query(ctx, `SELECT tenant,'',false,most_bytes,most_objects FROM freightctl_storage_limits()
		UNION ALL SELECT tenant,partner::text,false,most_bytes,most_objects FROM freightctl_partner_storage_limits()
		UNION ALL SELECT tenant,'',true,most_bytes,most_objects FROM freightctl_partner_storage_rules()`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (l StorageLimit, err error) {
		err = row.Scan(&l.Tenant, &l.Partner, &l.Every, &l.MaxBytes, &l.MaxObjects)
		return l, err
	})
}

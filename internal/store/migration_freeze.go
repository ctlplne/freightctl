package store

import (
	"context"
	"errors"
	"strings"
	"time"
	"unicode/utf8"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/jackc/pgx/v5"
)

// MigrationFreezeWindow is a period when no migration wave of the partner
// may be cut over (migration 172), like dates on a calendar when nobody
// moves house. State is read against the database clock: upcoming,
// in_force, ended or cancelled.
type MigrationFreezeWindow struct {
	ID          string     `json:"window_id"`
	StartsAt    time.Time  `json:"starts_at"`
	EndsAt      time.Time  `json:"ends_at"`
	Reason      string     `json:"reason"`
	State       string     `json:"state"`
	DeclaredBy  string     `json:"declared_by"`
	DeclaredAt  time.Time  `json:"declared_at"`
	CancelledBy string     `json:"cancelled_by,omitempty"`
	CancelledAt *time.Time `json:"cancelled_at,omitempty"`
	Replayed    bool       `json:"replayed,omitempty"`
}

// MigrationFreezePage is one page of the partner's freeze windows, latest
// start first.
type MigrationFreezePage struct {
	Windows []MigrationFreezeWindow `json:"windows"`
	Next    string                  `json:"next,omitempty"`
}

var (
	ErrMigrationFreezeInput = errors.New("invalid migration freeze window")
	// ErrMigrationFrozen means a freeze window is in force, so no wave of
	// the partner is cut over until it ends or is cancelled.
	ErrMigrationFrozen = errors.New("a migration freeze window is in force")
)

// MigrationFrozenError names the window that refused a cut-over.
type MigrationFrozenError struct{ Window MigrationFreezeWindow }

func (e *MigrationFrozenError) Error() string {
	return "a migration freeze window is in force until " + e.Window.EndsAt.UTC().Format(time.RFC3339) + " (" + e.Window.Reason + "); cut over after it ends"
}
func (e *MigrationFrozenError) Is(target error) bool { return target == ErrMigrationFrozen }

const maxMigrationFreeze = 90 * 24 * time.Hour

// MigrationFreezeID is the window a declaration key makes for a partner:
// declaring again with the same key is the same window.
func MigrationFreezeID(tenant, partner, key string) string {
	h := secure.Digest([]byte("freightctl-derived-migration-freeze\x00" + strings.ToLower(tenant) + "\x00" + strings.ToLower(partner) + "\x00" + key))
	b := []byte(h[:32])
	b[12] = '8'                                                    // version 8: application-defined
	b[16] = "89ab"[strings.IndexByte("0123456789abcdef", b[16])%4] // RFC 9562 variant
	s := string(b)
	return s[:8] + "-" + s[8:12] + "-" + s[12:16] + "-" + s[16:20] + "-" + s[20:]
}

const migrationFreezeColumns = `window_id::text,starts_at,ends_at,reason,
	CASE WHEN cancelled_at IS NOT NULL THEN 'cancelled' WHEN clock_timestamp()<starts_at THEN 'upcoming' WHEN clock_timestamp()<ends_at THEN 'in_force' ELSE 'ended' END,
	declared_by::text,declared_at,coalesce(cancelled_by::text,''),cancelled_at`

func scanMigrationFreeze(row pgx.Row) (*MigrationFreezeWindow, error) {
	w := &MigrationFreezeWindow{}
	err := row.Scan(&w.ID, &w.StartsAt, &w.EndsAt, &w.Reason, &w.State, &w.DeclaredBy, &w.DeclaredAt, &w.CancelledBy, &w.CancelledAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	// Answers give instants in UTC, whatever zone the server runs in.
	w.StartsAt, w.EndsAt, w.DeclaredAt = w.StartsAt.UTC(), w.EndsAt.UTC(), w.DeclaredAt.UTC()
	if w.CancelledAt != nil {
		at := w.CancelledAt.UTC()
		w.CancelledAt = &at
	}
	return w, err
}

func validFreezeReason(reason string) bool {
	if reason == "" || len(reason) > 500 || !utf8.ValidString(reason) || strings.TrimSpace(reason) != reason {
		return false
	}
	for _, r := range reason {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

// DeclareMigrationFreeze records a freeze window for the partner. Only an
// account manager declares one; it must end in the future and last at most
// 90 days, in whole seconds. Declaring again with the same key returns the
// first window (replayed); the same key with other dates or reason is a
// conflict.
func (s *Store) DeclareMigrationFreeze(ctx context.Context, scope Scope, key string, startsAt, endsAt time.Time, reason string) (*MigrationFreezeWindow, error) {
	startsAt, endsAt = startsAt.UTC(), endsAt.UTC()
	if !ValidBrowserOperationKey(key) || !startsAt.Equal(startsAt.Truncate(time.Second)) || !endsAt.Equal(endsAt.Truncate(time.Second)) ||
		!endsAt.After(startsAt) || endsAt.Sub(startsAt) > maxMigrationFreeze || !validFreezeReason(reason) {
		return nil, ErrMigrationFreezeInput
	}
	t, err := s.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	if err = t.Reauthorize(ctx); err != nil {
		return nil, err
	}
	if err = t.requireAccountManager(); err != nil {
		return nil, err
	}
	id := MigrationFreezeID(t.Scope.Tenant, t.Scope.Partner, key)
	if _, err = t.Tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('migration-freeze:'||$1,0))`, id); err != nil {
		return nil, err
	}
	if prior, err := scanMigrationFreeze(t.Tx.QueryRow(ctx, `SELECT `+migrationFreezeColumns+` FROM migration_freeze_windows WHERE window_id=$1`, id)); err == nil {
		if !prior.StartsAt.Equal(startsAt) || !prior.EndsAt.Equal(endsAt) || prior.Reason != reason {
			return nil, ErrConflict
		}
		prior.Replayed = true
		return prior, t.Tx.Commit(ctx)
	} else if !errors.Is(err, ErrNotFound) {
		return nil, err
	}
	now, err := t.DatabaseTime(ctx)
	if err != nil {
		return nil, err
	}
	if !endsAt.After(now) {
		return nil, ErrMigrationFreezeInput
	}
	event, err := t.Append(ctx, "MigrationFreezeDeclared", id, map[string]string{"window_id": id,
		"starts_at": startsAt.Format(time.RFC3339), "ends_at": endsAt.Format(time.RFC3339), "reason": reason})
	if err != nil {
		return nil, err
	}
	w, err := scanMigrationFreeze(t.Tx.QueryRow(ctx, `INSERT INTO migration_freeze_windows(tenant_id,partner_id,window_id,starts_at,ends_at,reason,declared_by,declared_event_id)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8) RETURNING `+migrationFreezeColumns, t.Scope.Tenant, t.Scope.Partner, id, startsAt, endsAt, reason, t.Actor, event))
	if err != nil {
		return nil, constraintError(err)
	}
	return w, t.Tx.Commit(ctx)
}

// CancelMigrationFreeze ends a window that has not ended yet. Cancelling a
// cancelled window again returns it (replayed).
func (s *Store) CancelMigrationFreeze(ctx context.Context, scope Scope, id string) (*MigrationFreezeWindow, error) {
	if !ValidID(id) {
		return nil, ErrNotFound
	}
	t, err := s.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	if err = t.Reauthorize(ctx); err != nil {
		return nil, err
	}
	if err = t.requireAccountManager(); err != nil {
		return nil, err
	}
	current, err := scanMigrationFreeze(t.Tx.QueryRow(ctx, `SELECT `+migrationFreezeColumns+` FROM migration_freeze_windows WHERE window_id=$1 FOR UPDATE`, id))
	if err != nil {
		return nil, err
	}
	switch current.State {
	case "cancelled":
		current.Replayed = true
		return current, t.Tx.Commit(ctx)
	case "ended":
		return nil, ErrState
	}
	event, err := t.Append(ctx, "MigrationFreezeCancelled", id, map[string]string{"window_id": id})
	if err != nil {
		return nil, err
	}
	w, err := scanMigrationFreeze(t.Tx.QueryRow(ctx, `UPDATE migration_freeze_windows SET cancelled_by=$2,cancelled_event_id=$3,cancelled_at=clock_timestamp()
		WHERE window_id=$1 RETURNING `+migrationFreezeColumns, id, t.Actor, event))
	if err != nil {
		return nil, constraintError(err)
	}
	return w, t.Tx.Commit(ctx)
}

// MigrationFreezeWindows lists the partner's freeze windows, latest start
// first; any account of the partner may read them. after names the last
// window of the previous page.
func (s *Store) MigrationFreezeWindows(ctx context.Context, scope Scope, after string, limit int) (*MigrationFreezePage, error) {
	if (after != "" && !ValidID(after)) || limit < 1 || limit > 100 {
		return nil, ErrMigrationFreezeInput
	}
	t, err := s.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	if after != "" {
		var known bool
		if err = t.Tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM migration_freeze_windows WHERE window_id=$1)`, after).Scan(&known); err != nil {
			return nil, err
		}
		if !known {
			return nil, ErrMigrationFreezeInput
		}
	}
	rows, err := t.Tx.Query(ctx, `SELECT `+migrationFreezeColumns+` FROM migration_freeze_windows
		WHERE ($1='' OR (starts_at,window_id)<(SELECT a.starts_at,a.window_id FROM migration_freeze_windows a WHERE a.window_id=nullif($1,'')::uuid))
		ORDER BY starts_at DESC,window_id DESC LIMIT $2`, after, limit+1)
	if err != nil {
		return nil, err
	}
	page := &MigrationFreezePage{Windows: []MigrationFreezeWindow{}}
	for rows.Next() {
		w, err := scanMigrationFreeze(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		page.Windows = append(page.Windows, *w)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return nil, err
	}
	if len(page.Windows) > limit {
		page.Next = page.Windows[limit-1].ID
		page.Windows = page.Windows[:limit]
	}
	if err = t.Reauthorize(ctx); err != nil {
		return nil, err
	}
	return page, t.Tx.Commit(ctx)
}

// migrationFreezeInForce returns the partner's window in force now, if any:
// the one ending last.
func (t *Transaction) migrationFreezeInForce(ctx context.Context) (*MigrationFreezeWindow, error) {
	w, err := scanMigrationFreeze(t.Tx.QueryRow(ctx, `SELECT `+migrationFreezeColumns+` FROM migration_freeze_windows
		WHERE cancelled_at IS NULL AND clock_timestamp()>=starts_at AND clock_timestamp()<ends_at ORDER BY ends_at DESC,window_id LIMIT 1`))
	if errors.Is(err, ErrNotFound) {
		return nil, nil
	}
	return w, err
}

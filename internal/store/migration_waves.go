package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// MigrationWave is one controlled step of an estate migration: what was
// copied from which incumbent account into which folder, and whether the
// copy has been cut over to or rolled back.
type MigrationWave struct {
	ID               string     `json:"wave_id"`
	SourceAddress    string     `json:"source_address"`
	SourceUser       string     `json:"source_user"`
	SourceHost       string     `json:"source_host_fingerprint"`
	SourceRoot       string     `json:"source_root"`
	Target           string     `json:"target"`
	ManifestSHA256   string     `json:"manifest_sha256"`
	Copied           int        `json:"copied"`
	Refused          int        `json:"refused"`
	Bytes            int64      `json:"bytes"`
	State            string     `json:"state"`
	ComparisonSHA256 string     `json:"comparison_sha256,omitempty"`
	Returned         *int       `json:"returned,omitempty"`
	RollbackSHA256   string     `json:"rollback_sha256,omitempty"`
	RecordedAt       time.Time  `json:"recorded_at"`
	CutOverAt        *time.Time `json:"cut_over_at,omitempty"`
	RolledBackAt     *time.Time `json:"rolled_back_at,omitempty"`
}

type migrationWaveRecorded struct {
	ID             string `json:"wave_id"`
	SourceAddress  string `json:"source_address"`
	SourceUser     string `json:"source_user"`
	SourceHost     string `json:"source_host_fingerprint"`
	SourceRoot     string `json:"source_root"`
	Target         string `json:"target"`
	ManifestSHA256 string `json:"manifest_sha256"`
	Copied         int    `json:"copied"`
	Refused        int    `json:"refused"`
	Bytes          int64  `json:"bytes"`
}

var ErrMigrationWaveInput = errors.New("invalid migration wave")

const migrationWaveColumns = `wave_id::text,source_address,source_user,source_host_fingerprint,source_root,target,manifest_sha256,copied,refused,bytes,state,
	coalesce(comparison_sha256,''),returned,coalesce(rollback_sha256,''),recorded_at,cut_over_at,rolled_back_at`

func scanMigrationWave(row pgx.Row) (*MigrationWave, error) {
	w := &MigrationWave{}
	err := row.Scan(&w.ID, &w.SourceAddress, &w.SourceUser, &w.SourceHost, &w.SourceRoot, &w.Target, &w.ManifestSHA256, &w.Copied, &w.Refused, &w.Bytes,
		&w.State, &w.ComparisonSHA256, &w.Returned, &w.RollbackSHA256, &w.RecordedAt, &w.CutOverAt, &w.RolledBackAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	return w, err
}

// MigrationWaveStatus reads one wave of this account.
func (s *Store) MigrationWaveStatus(ctx context.Context, scope Scope, id string) (*MigrationWave, error) {
	if !ValidID(id) {
		return nil, ErrNotFound
	}
	t, err := s.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	w, err := scanMigrationWave(t.Tx.QueryRow(ctx, `SELECT `+migrationWaveColumns+` FROM migration_waves WHERE wave_id=$1`, id))
	if err != nil {
		return nil, err
	}
	return w, t.Tx.Commit(ctx)
}

// RecordMigrationWave records a finished copy once. Recording the same wave
// again returns the first record unchanged.
func (s *Store) RecordMigrationWave(ctx context.Context, scope Scope, w MigrationWave) (*MigrationWave, error) {
	if !ValidID(w.ID) || !validHex64(w.ManifestSHA256) || w.Copied < 0 || w.Refused < 0 || w.Bytes < 0 {
		return nil, ErrMigrationWaveInput
	}
	t, err := s.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	if err = t.Reauthorize(ctx); err != nil {
		return nil, err
	}
	if err = t.Require("write"); err != nil {
		return nil, err
	}
	if _, err = t.Tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('migration-wave:'||$1,0))`, w.ID); err != nil {
		return nil, err
	}
	if prior, err := scanMigrationWave(t.Tx.QueryRow(ctx, `SELECT `+migrationWaveColumns+` FROM migration_waves WHERE wave_id=$1`, w.ID)); err == nil {
		return prior, t.Tx.Commit(ctx)
	} else if !errors.Is(err, ErrNotFound) {
		return nil, err
	}
	event, err := t.Append(ctx, "MigrationWaveRecorded", w.ID, migrationWaveRecorded{w.ID, w.SourceAddress, w.SourceUser, w.SourceHost, w.SourceRoot, w.Target, w.ManifestSHA256, w.Copied, w.Refused, w.Bytes})
	if err != nil {
		return nil, err
	}
	recorded, err := scanMigrationWave(t.Tx.QueryRow(ctx, `INSERT INTO migration_waves(tenant_id,partner_id,actor_id,wave_id,source_address,source_user,source_host_fingerprint,source_root,target,
		manifest_sha256,copied,refused,bytes,state,recorded_event_id) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,'copied',$14) RETURNING `+migrationWaveColumns,
		t.Scope.Tenant, t.Scope.Partner, t.Actor, w.ID, w.SourceAddress, w.SourceUser, w.SourceHost, w.SourceRoot, w.Target, w.ManifestSHA256, w.Copied, w.Refused, w.Bytes, event))
	if err != nil {
		return nil, constraintError(err)
	}
	return recorded, t.Tx.Commit(ctx)
}

// CutOverMigrationWave moves a copied wave into effect, naming the
// comparison that found the incumbent and the copy identical.
func (s *Store) CutOverMigrationWave(ctx context.Context, scope Scope, id, comparisonSHA256 string) (*MigrationWave, error) {
	if !ValidID(id) || !validHex64(comparisonSHA256) {
		return nil, ErrMigrationWaveInput
	}
	return s.changeMigrationWave(ctx, scope, id, "copied", func(t *Transaction) (*MigrationWave, error) {
		event, err := t.Append(ctx, "MigrationWaveCutOver", id, map[string]string{"wave_id": id, "comparison_sha256": comparisonSHA256})
		if err != nil {
			return nil, err
		}
		return scanMigrationWave(t.Tx.QueryRow(ctx, `UPDATE migration_waves SET state='cut_over',comparison_sha256=$2,cut_over_event_id=$3 WHERE wave_id=$1 RETURNING `+migrationWaveColumns,
			id, comparisonSHA256, event))
	})
}

// RollBackMigrationWave marks a cut-over wave undone, naming how many files
// went back to the incumbent and the digest of that report.
func (s *Store) RollBackMigrationWave(ctx context.Context, scope Scope, id string, returned int, reportSHA256 string) (*MigrationWave, error) {
	if !ValidID(id) || returned < 0 || !validHex64(reportSHA256) {
		return nil, ErrMigrationWaveInput
	}
	return s.changeMigrationWave(ctx, scope, id, "cut_over", func(t *Transaction) (*MigrationWave, error) {
		event, err := t.Append(ctx, "MigrationWaveRolledBack", id, map[string]any{"wave_id": id, "returned": returned, "rollback_sha256": reportSHA256})
		if err != nil {
			return nil, err
		}
		return scanMigrationWave(t.Tx.QueryRow(ctx, `UPDATE migration_waves SET state='rolled_back',returned=$2,rollback_sha256=$3,rolled_back_at=clock_timestamp(),rolled_back_event_id=$4 WHERE wave_id=$1 RETURNING `+migrationWaveColumns,
			id, returned, reportSHA256, event))
	})
}

func (s *Store) changeMigrationWave(ctx context.Context, scope Scope, id, from string, change func(*Transaction) (*MigrationWave, error)) (*MigrationWave, error) {
	t, err := s.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	if err = t.Reauthorize(ctx); err != nil {
		return nil, err
	}
	if err = t.Require("write"); err != nil {
		return nil, err
	}
	current, err := scanMigrationWave(t.Tx.QueryRow(ctx, `SELECT `+migrationWaveColumns+` FROM migration_waves WHERE wave_id=$1 FOR UPDATE`, id))
	if err != nil {
		return nil, err
	}
	if current.State != from {
		return nil, ErrState
	}
	changed, err := change(t)
	if err != nil {
		return nil, constraintError(err)
	}
	return changed, t.Tx.Commit(ctx)
}

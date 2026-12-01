package store

import (
	"context"
	"encoding/json"
	"errors"
	"regexp"
	"time"
	"unicode/utf8"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/jackc/pgx/v5"
)

var reportDefinitionName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._-]{0,79}$`)
var reportDefinitionKey = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)

// A saved definition contains selectors and a relative window, never an old
// absolute interval. A run resolves it against one explicit due instant.
type ActivityReportDefinitionInput struct {
	RequestKey    string   `json:"request_key"`
	Name          string   `json:"name"`
	Actor         string   `json:"actor_id,omitempty"`
	Resource      string   `json:"resource_id,omitempty"`
	Kinds         []string `json:"kinds"`
	WindowSeconds int      `json:"window_seconds"`
}

type ActivityReportDefinition struct {
	ID string `json:"id"`
	ActivityReportDefinitionInput
	Creator   string    `json:"creator_actor_id"`
	Hash      string    `json:"definition_hash"`
	CreatedAt time.Time `json:"created_at"`
	EventID   string    `json:"created_event_id"`
}

type ActivityReportDefinitionPage struct {
	Definitions []ActivityReportDefinition `json:"definitions"`
	Next        string                     `json:"next,omitempty"`
}

func NormalizeActivityReportDefinition(d ActivityReportDefinitionInput) (ActivityReportDefinitionInput, error) {
	if !reportDefinitionKey.MatchString(d.RequestKey) || !reportDefinitionName.MatchString(d.Name) || d.WindowSeconds < 1 || d.WindowSeconds > 31*24*3600 {
		return ActivityReportDefinitionInput{}, ErrExchangeInput
	}
	// Reuse the exact report selector validator. This also sorts and deduplicates
	// kinds, so idempotency compares the meaning instead of input order.
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	r, err := NormalizeActivityReport(ActivityReportRequest{Actor: d.Actor, Resource: d.Resource, Kinds: d.Kinds,
		From: now.Format(time.RFC3339), Until: now.Add(time.Duration(d.WindowSeconds) * time.Second).Format(time.RFC3339)})
	if err != nil {
		return ActivityReportDefinitionInput{}, err
	}
	d.Kinds = r.Kinds
	return d, nil
}

func DecodeActivityReportDefinition(raw []byte) (*ActivityReportDefinitionInput, error) {
	var d ActivityReportDefinitionInput
	if !utf8.Valid(raw) || decodeExchangeJSONBound(raw, &d, 8<<10) != nil {
		return nil, ErrExchangeInput
	}
	n, err := NormalizeActivityReportDefinition(d)
	return &n, err
}

func (d ActivityReportDefinitionInput) At(due time.Time) (ActivityReportRequest, error) {
	n, err := NormalizeActivityReportDefinition(d)
	if err != nil || due.IsZero() {
		return ActivityReportRequest{}, ErrExchangeInput
	}
	until := due.UTC().Truncate(time.Microsecond)
	return NormalizeActivityReport(ActivityReportRequest{Actor: n.Actor, Resource: n.Resource, Kinds: n.Kinds,
		From:  until.Add(-time.Duration(n.WindowSeconds) * time.Second).Format(time.RFC3339Nano),
		Until: until.Format(time.RFC3339Nano)})
}

func (s *Store) CreateActivityReportDefinition(ctx context.Context, scope Scope, input ActivityReportDefinitionInput) (*ActivityReportDefinition, error) {
	d, err := NormalizeActivityReportDefinition(input)
	if err != nil {
		return nil, err
	}
	wire, err := json.Marshal(d)
	if err != nil {
		return nil, err
	}
	hash := secure.Digest(wire)
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	t, err := s.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	if err = t.reportDefinitionAuthority(); err != nil {
		return nil, err
	}
	if _, err = t.Tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, scope.Tenant+":"+scope.Partner+":"+t.Actor+":report-definition:"+d.RequestKey); err != nil {
		return nil, err
	}
	prior, err := t.activityReportDefinitionByKey(ctx, d.RequestKey)
	if err == nil {
		if prior.Hash != hash {
			return nil, ErrConflict
		}
		if err = t.Reauthorize(ctx); err != nil {
			return nil, err
		}
		if err = t.reportDefinitionAuthority(); err != nil {
			return nil, err
		}
		return prior, t.Tx.Commit(ctx)
	}
	if !errors.Is(err, ErrNotFound) {
		return nil, err
	}
	if err = t.Reauthorize(ctx); err != nil {
		return nil, err
	}
	if err = t.reportDefinitionAuthority(); err != nil {
		return nil, err
	}
	at, err := t.DatabaseTime(ctx)
	if err != nil {
		return nil, err
	}
	result := &ActivityReportDefinition{ID: secure.NewID(), ActivityReportDefinitionInput: d, Creator: t.Actor, Hash: hash, CreatedAt: at.UTC()}
	event, err := t.Append(ctx, "ActivityReportDefinitionSaved", result.ID, map[string]any{
		"schema_version": 1, "definition": d, "definition_hash": hash, "request_key": d.RequestKey, "created_at": result.CreatedAt,
	})
	if err != nil {
		return nil, err
	}
	result.EventID = event
	_, err = t.Tx.Exec(ctx, `INSERT INTO activity_report_definitions(tenant_id,partner_id,definition_id,actor_id,request_key,definition_wire,definition_hash,created_at,event_id) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
		scope.Tenant, scope.Partner, result.ID, t.Actor, d.RequestKey, string(wire), hash, result.CreatedAt, event)
	if err != nil {
		return nil, err
	}
	return result, t.Tx.Commit(ctx)
}

func (t *Transaction) reportDefinitionAuthority() error {
	if err := t.Require("audit_read"); err != nil {
		return err
	}
	if t.Root != "/" {
		return ErrForbidden
	}
	return nil
}

const reportDefinitionColumns = `definition_id::text,actor_id::text,definition_wire,definition_hash,created_at,event_id::text`

func scanActivityReportDefinition(row pgx.Row) (*ActivityReportDefinition, error) {
	d := &ActivityReportDefinition{}
	var wire string
	err := row.Scan(&d.ID, &d.Creator, &wire, &d.Hash, &d.CreatedAt, &d.EventID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if err = json.Unmarshal([]byte(wire), &d.ActivityReportDefinitionInput); err != nil {
		return nil, ErrIsolation
	}
	if secure.Digest([]byte(wire)) != d.Hash {
		return nil, ErrIsolation
	}
	if _, err = NormalizeActivityReportDefinition(d.ActivityReportDefinitionInput); err != nil {
		return nil, ErrIsolation
	}
	d.CreatedAt = d.CreatedAt.UTC()
	return d, nil
}

func (t *Transaction) activityReportDefinitionByKey(ctx context.Context, key string) (*ActivityReportDefinition, error) {
	return scanActivityReportDefinition(t.Tx.QueryRow(ctx, `SELECT `+reportDefinitionColumns+` FROM activity_report_definitions WHERE actor_id=$1 AND request_key=$2`, t.Actor, key))
}

func (s *Store) ActivityReportDefinition(ctx context.Context, scope Scope, id string) (*ActivityReportDefinition, error) {
	if !ValidID(id) {
		return nil, ErrExchangeInput
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	t, err := s.begin(ctx, scope, pgx.TxOptions{AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	if err = t.reportDefinitionAuthority(); err != nil {
		return nil, err
	}
	d, err := scanActivityReportDefinition(t.Tx.QueryRow(ctx, `SELECT `+reportDefinitionColumns+` FROM activity_report_definitions WHERE actor_id=$1 AND definition_id=$2`, t.Actor, id))
	if err != nil {
		return nil, err
	}
	if err = t.Reauthorize(ctx); err != nil {
		return nil, err
	}
	if err = t.reportDefinitionAuthority(); err != nil {
		return nil, err
	}
	return d, t.Tx.Commit(ctx)
}

func (s *Store) ActivityReportDefinitions(ctx context.Context, scope Scope, after string, limit int) (*ActivityReportDefinitionPage, error) {
	if after != "" && !ValidID(after) || limit < 1 || limit > 100 {
		return nil, ErrLimit
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	t, err := s.begin(ctx, scope, pgx.TxOptions{AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	if err = t.reportDefinitionAuthority(); err != nil {
		return nil, err
	}
	rows, err := t.Tx.Query(ctx, `SELECT `+reportDefinitionColumns+` FROM activity_report_definitions WHERE actor_id=$1 AND ($2='' OR definition_id>nullif($2,'')::uuid) ORDER BY definition_id LIMIT $3`, t.Actor, after, limit+1)
	if err != nil {
		return nil, err
	}
	page := &ActivityReportDefinitionPage{Definitions: []ActivityReportDefinition{}}
	for rows.Next() {
		d, e := scanActivityReportDefinition(rows)
		if e != nil {
			rows.Close()
			return nil, e
		}
		if len(page.Definitions) == limit {
			page.Next = page.Definitions[len(page.Definitions)-1].ID
			break
		}
		page.Definitions = append(page.Definitions, *d)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return nil, err
	}
	if err = t.Reauthorize(ctx); err != nil {
		return nil, err
	}
	if err = t.reportDefinitionAuthority(); err != nil {
		return nil, err
	}
	return page, t.Tx.Commit(ctx)
}

func (s *Store) ResolveActivityReportDefinition(ctx context.Context, scope Scope, id string) (ActivityReportRequest, error) {
	d, err := s.ActivityReportDefinition(ctx, scope, id)
	if err != nil {
		return ActivityReportRequest{}, err
	}
	// Database time is captured after the definition lookup. Export opens its own
	// repeatable-read view and rechecks authority before releasing signed bytes.
	t, err := s.begin(ctx, scope, pgx.TxOptions{AccessMode: pgx.ReadOnly})
	if err != nil {
		return ActivityReportRequest{}, err
	}
	defer t.Tx.Rollback(ctx)
	if err = t.reportDefinitionAuthority(); err != nil {
		return ActivityReportRequest{}, err
	}
	if t.Actor != d.Creator {
		return ActivityReportRequest{}, ErrForbidden
	}
	now, err := t.DatabaseTime(ctx)
	if err != nil {
		return ActivityReportRequest{}, err
	}
	if err = t.Reauthorize(ctx); err != nil {
		return ActivityReportRequest{}, err
	}
	if err = t.reportDefinitionAuthority(); err != nil {
		return ActivityReportRequest{}, err
	}
	if err = t.Tx.Commit(ctx); err != nil {
		return ActivityReportRequest{}, err
	}
	return d.ActivityReportDefinitionInput.At(now)
}

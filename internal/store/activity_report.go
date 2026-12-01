package store

import (
	"context"
	"slices"
	"time"
	"unicode/utf8"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/jackc/pgx/v5"
)

// ActivityReportRequest selects a small, explicit set of event kinds. The
// half-open UTC window and optional exact actor/resource IDs are the same
// selectors accepted by audit history, so its pages can check these totals.
type ActivityReportRequest struct {
	Actor    string   `json:"actor_id,omitempty"`
	Resource string   `json:"resource_id,omitempty"`
	Kinds    []string `json:"kinds"`
	From     string   `json:"from"`
	Until    string   `json:"until"`
}

type ActivityReportCount struct {
	Kind  string `json:"kind"`
	Count int64  `json:"count"`
}

type ActivityReportResult struct {
	Profile     string                `json:"profile"`
	Tenant      string                `json:"tenant_id"`
	Partner     string                `json:"partner_id"`
	Reader      string                `json:"reader_actor_id"`
	From        string                `json:"from"`
	Until       string                `json:"until"`
	Actor       string                `json:"actor_id,omitempty"`
	Resource    string                `json:"resource_id,omitempty"`
	ObservedAt  time.Time             `json:"observed_at"`
	Observation string                `json:"observation"`
	Source      string                `json:"source"`
	Payloads    string                `json:"payloads"`
	Counts      []ActivityReportCount `json:"counts"`
	Total       int64                 `json:"total"`
}

// ActivityReportSnapshot contains exactly the metadata rows used to make its
// counts. An independent verifier can recount them without database access.
type ActivityReportSnapshot struct {
	Format   string               `json:"format"`
	ID       string               `json:"id"`
	Report   ActivityReportResult `json:"report"`
	Events   []AuditHistoryEvent  `json:"events"`
	Boundary string               `json:"protection_boundary"`
}

func NormalizeActivityReport(r ActivityReportRequest) (ActivityReportRequest, error) {
	if r.Actor != "" && !ValidID(r.Actor) || r.Resource != "" && !ValidID(r.Resource) || len(r.Kinds) < 1 || len(r.Kinds) > 16 || r.From == "" || r.Until == "" {
		return ActivityReportRequest{}, ErrExchangeInput
	}
	from, err := auditHistoryTime(r.From)
	if err != nil {
		return ActivityReportRequest{}, err
	}
	until, err := auditHistoryTime(r.Until)
	if err != nil || !from.Before(until) || until.Sub(from) > 31*24*time.Hour {
		return ActivityReportRequest{}, ErrExchangeInput
	}
	r.From, r.Until = from.Format(time.RFC3339Nano), until.Format(time.RFC3339Nano)
	for _, kind := range r.Kinds {
		if !auditHistoryKind.MatchString(kind) {
			return ActivityReportRequest{}, ErrExchangeInput
		}
	}
	r.Kinds = append([]string{}, r.Kinds...)
	slices.Sort(r.Kinds)
	r.Kinds = slices.Compact(r.Kinds)
	return r, nil
}

func DecodeActivityReport(raw []byte) (*ActivityReportRequest, error) {
	var r ActivityReportRequest
	if !utf8.Valid(raw) || decodeExchangeJSONBound(raw, &r, 8<<10) != nil {
		return nil, ErrExchangeInput
	}
	normalized, err := NormalizeActivityReport(r)
	return &normalized, err
}

// ActivityReport counts immutable event metadata in one SQL statement. It
// never reads the payload column. A later report may differ when new events
// have been committed; observed_at is the observation time, not a freeze.
func (s *Store) ActivityReport(ctx context.Context, scope Scope, input ActivityReportRequest) (*ActivityReportResult, error) {
	r, err := NormalizeActivityReport(input)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	t, err := s.begin(ctx, scope, pgx.TxOptions{AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	if err = t.Require("audit_read"); err != nil {
		return nil, err
	}
	if t.Root != "/" {
		return nil, ErrForbidden
	}
	result := &ActivityReportResult{Profile: "event-activity-counts-v1", Tenant: scope.Tenant, Partner: scope.Partner, Reader: t.Actor,
		From: r.From, Until: r.Until, Actor: r.Actor, Resource: r.Resource, Observation: "single-statement-snapshot", Source: "events", Payloads: "omitted",
		Counts: make([]ActivityReportCount, len(r.Kinds))}
	for i, kind := range r.Kinds {
		result.Counts[i].Kind = kind
	}
	rows, err := t.Tx.Query(ctx, `SELECT kind,count(*) FROM events
 WHERE tenant_id=$1 AND partner_id=$2 AND happened_at >= $3::timestamptz AND happened_at < $4::timestamptz
 AND kind=ANY($5::text[]) AND ($6='' OR actor_id=nullif($6,'')::uuid)
 AND ($7='' OR resource_id=nullif($7,'')::uuid) GROUP BY kind ORDER BY kind`,
		scope.Tenant, scope.Partner, r.From, r.Until, r.Kinds, r.Actor, r.Resource)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var kind string
		var count int64
		if err = rows.Scan(&kind, &count); err != nil {
			rows.Close()
			return nil, err
		}
		i, found := slices.BinarySearch(r.Kinds, kind)
		if !found || count < 0 {
			rows.Close()
			return nil, ErrIsolation
		}
		result.Counts[i].Count = count
		result.Total += count
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		return nil, err
	}
	if err = t.Reauthorize(ctx); err != nil {
		return nil, err
	}
	if err = t.Require("audit_read"); err != nil {
		return nil, err
	}
	if t.Root != "/" {
		return nil, ErrForbidden
	}
	if err = t.Tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&result.ObservedAt); err != nil {
		return nil, err
	}
	result.ObservedAt = result.ObservedAt.UTC()
	return result, t.Tx.Commit(ctx)
}

// SnapshotActivityReport reads a complete bounded result from one PostgreSQL
// MVCC view. An overlarge selection fails instead of signing partial totals.
// The signing service performs a separate live authority check before release.
func (s *Store) SnapshotActivityReport(ctx context.Context, scope Scope, input ActivityReportRequest, maxEvents, maxBytes int) (*ActivityReportSnapshot, error) {
	r, err := NormalizeActivityReport(input)
	if err != nil {
		return nil, err
	}
	if maxEvents < 1 || maxEvents > 100000 || maxBytes < 1024 || maxBytes > secure.MaxAuditPayload {
		return nil, ErrLimit
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	t, err := s.begin(ctx, scope, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	if err = t.Require("audit_read"); err != nil {
		return nil, err
	}
	if t.Root != "/" {
		return nil, ErrForbidden
	}
	snapshot := &ActivityReportSnapshot{Format: secure.ActivityReportFormat, ID: secure.NewID(), Events: make([]AuditHistoryEvent, 0),
		Boundary: "Signature detects changes after export. It does not prove that database history was unmodified before this snapshot, that retained evidence is protected, or that a receiver consumed an artifact."}
	report := &snapshot.Report
	*report = ActivityReportResult{Profile: "event-activity-counts-v1", Tenant: scope.Tenant, Partner: scope.Partner, Reader: t.Actor,
		From: r.From, Until: r.Until, Actor: r.Actor, Resource: r.Resource, Observation: "repeatable-read-snapshot", Source: "events", Payloads: "omitted",
		Counts: make([]ActivityReportCount, len(r.Kinds))}
	for i, kind := range r.Kinds {
		report.Counts[i].Kind = kind
	}
	if err = t.Tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&report.ObservedAt); err != nil {
		return nil, err
	}
	report.ObservedAt = report.ObservedAt.UTC()
	rows, err := t.Tx.Query(ctx, `SELECT event_id::text,actor_id::text,kind,resource_id::text,happened_at FROM events
 WHERE tenant_id=$1 AND partner_id=$2 AND happened_at >= $3::timestamptz AND happened_at < $4::timestamptz
 AND kind=ANY($5::text[]) AND ($6='' OR actor_id=nullif($6,'')::uuid)
 AND ($7='' OR resource_id=nullif($7,'')::uuid) ORDER BY happened_at,event_id LIMIT $8`,
		scope.Tenant, scope.Partner, r.From, r.Until, r.Kinds, r.Actor, r.Resource, maxEvents+1)
	if err != nil {
		return nil, err
	}
	budget := 1024
	for rows.Next() {
		var event AuditHistoryEvent
		if err = rows.Scan(&event.ID, &event.Actor, &event.Kind, &event.Resource, &event.At); err != nil {
			rows.Close()
			return nil, err
		}
		event.At = event.At.UTC()
		budget += len(event.Kind) + 512
		if len(snapshot.Events) >= maxEvents || budget > maxBytes || !ValidID(event.ID) || !ValidID(event.Actor) || !ValidID(event.Resource) {
			rows.Close()
			return nil, ErrLimit
		}
		i, found := slices.BinarySearch(r.Kinds, event.Kind)
		if !found {
			rows.Close()
			return nil, ErrIsolation
		}
		report.Counts[i].Count++
		report.Total++
		snapshot.Events = append(snapshot.Events, event)
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		return nil, err
	}
	if err = t.Tx.Commit(ctx); err != nil {
		return nil, err
	}
	return snapshot, nil
}

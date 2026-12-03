package store

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/jackc/pgx/v5"
)

type ActivityReportScheduleResult struct {
	ID             string             `json:"id"`
	ScheduleID     string             `json:"schedule_id"`
	Due            time.Time          `json:"due"`
	ClaimFence     int64              `json:"claim_fence"`
	DefinitionHash string             `json:"definition_hash"`
	SnapshotID     string             `json:"snapshot_id"`
	Envelope       secure.SignedAudit `json:"envelope"`
	EnvelopeHash   string             `json:"envelope_hash"`
	PayloadHash    string             `json:"payload_hash"`
	Total          int64              `json:"total"`
	CreatedAt      time.Time          `json:"created_at"`
	EventID        string             `json:"event_id"`
}

func validateScheduledReportSnapshot(payload []byte, request ActivityReportRequest, scope Scope, actor string) (*ActivityReportSnapshot, error) {
	if len(payload) == 0 || len(payload) > secure.MaxAuditPayload {
		return nil, ErrLimit
	}
	var snapshot ActivityReportSnapshot
	d := json.NewDecoder(bytes.NewReader(payload))
	d.DisallowUnknownFields()
	if d.Decode(&snapshot) != nil || d.Decode(new(any)) != io.EOF {
		return nil, ErrExchangeInput
	}
	var canonical bytes.Buffer
	e := json.NewEncoder(&canonical)
	e.SetEscapeHTML(false)
	if e.Encode(snapshot) != nil || !bytes.Equal(canonical.Bytes(), payload) {
		return nil, ErrExchangeInput
	}
	r := snapshot.Report
	if snapshot.Format != secure.ActivityReportFormat || !ValidID(snapshot.ID) ||
		r.Profile != "event-activity-counts-v1" || r.Observation != "repeatable-read-snapshot" || r.Source != "events" || r.Payloads != "omitted" ||
		r.Tenant != scope.Tenant || r.Partner != scope.Partner || r.Reader != actor ||
		r.From != request.From || r.Until != request.Until || r.Actor != request.Actor || r.Resource != request.Resource ||
		r.ObservedAt.IsZero() || len(r.Counts) != len(request.Kinds) || r.Total != int64(len(snapshot.Events)) ||
		len(snapshot.Events) > 100000 {
		return nil, ErrExchangeInput
	}
	from, err := time.Parse(time.RFC3339Nano, request.From)
	if err != nil {
		return nil, ErrExchangeInput
	}
	until, err := time.Parse(time.RFC3339Nano, request.Until)
	if err != nil {
		return nil, ErrExchangeInput
	}
	counts := make(map[string]int64, len(request.Kinds))
	for _, ev := range snapshot.Events {
		if !ValidID(ev.ID) || !ValidID(ev.Actor) || !ValidID(ev.Resource) || ev.At.Before(from) || !ev.At.Before(until) ||
			(request.Actor != "" && ev.Actor != request.Actor) || (request.Resource != "" && ev.Resource != request.Resource) {
			return nil, ErrExchangeInput
		}
		counts[ev.Kind]++
	}
	var sum int64
	for i, kind := range request.Kinds {
		if r.Counts[i].Kind != kind || r.Counts[i].Count != counts[kind] {
			return nil, ErrExchangeInput
		}
		sum += r.Counts[i].Count
	}
	if sum != r.Total {
		return nil, ErrExchangeInput
	}
	return &snapshot, nil
}

func (s *Store) CompleteActivityReportSchedule(ctx context.Context, scope Scope, claim ActivityReportScheduleClaim, envelope *secure.SignedAudit) (*ActivityReportScheduleResult, error) {
	if err := secure.VerifySignedAudit(envelope, secure.ActivityReportFormat); err != nil {
		return nil, ErrExchangeInput
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	t, err := s.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	if err = t.AssertActivityReportScheduleClaim(ctx, claim); err != nil {
		return nil, err
	}
	definition, err := scanActivityReportDefinition(t.Tx.QueryRow(ctx, `SELECT `+reportDefinitionColumns+` FROM activity_report_definitions WHERE actor_id=$1 AND definition_id=$2`, t.Actor, claim.DefinitionID))
	if err != nil {
		return nil, err
	}
	if definition.Hash != claim.DefinitionHash {
		return nil, ErrRevision
	}
	request, err := definition.ActivityReportDefinitionInput.At(claim.Due)
	if err != nil {
		return nil, err
	}
	snapshot, err := validateScheduledReportSnapshot(envelope.Payload, request, scope, t.Actor)
	if err != nil {
		return nil, err
	}
	wire, err := json.Marshal(envelope)
	if err != nil || len(wire) > 24<<20 {
		return nil, ErrLimit
	}
	at, err := t.DatabaseTime(ctx)
	if err != nil {
		return nil, err
	}
	var every int64
	if err = t.Tx.QueryRow(ctx, `SELECT (input_wire::jsonb->>'every_seconds')::bigint FROM activity_report_schedules WHERE schedule_id=$1 AND actor_id=$2`, claim.ScheduleID, t.Actor).Scan(&every); err != nil {
		return nil, err
	}
	next := claim.Due.Add(time.Duration(every) * time.Second)
	result := &ActivityReportScheduleResult{ID: secure.NewID(), ScheduleID: claim.ScheduleID, Due: claim.Due,
		ClaimFence: claim.Fence, DefinitionHash: claim.DefinitionHash, SnapshotID: snapshot.ID, Envelope: *envelope,
		EnvelopeHash: secure.Digest(wire), PayloadHash: secure.Digest(envelope.Payload), Total: snapshot.Report.Total, CreatedAt: at}
	event, err := t.Append(ctx, "ActivityReportScheduleCompleted", claim.ScheduleID, map[string]any{
		"result_id": result.ID, "snapshot_id": result.SnapshotID, "due_us": claim.Due.UnixMicro(),
		"claim_fence": claim.Fence, "lease_owner": claim.LeaseOwner, "definition_hash": claim.DefinitionHash,
		"envelope_hash": result.EnvelopeHash, "payload_hash": result.PayloadHash,
		"key_sha256_der": envelope.KeyFingerprint, "total": result.Total, "next_due_us": next.UnixMicro(),
	})
	if err != nil {
		return nil, err
	}
	result.EventID = event
	_, err = t.Tx.Exec(ctx, `INSERT INTO activity_report_schedule_results(tenant_id,partner_id,actor_id,result_id,schedule_id,due,claim_fence,lease_owner,definition_hash,snapshot_id,envelope_wire,envelope_hash,payload_hash,key_fingerprint,total_count,created_at,event_id) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17)`, scope.Tenant, scope.Partner, t.Actor, result.ID, claim.ScheduleID, claim.Due, claim.Fence, claim.LeaseOwner, claim.DefinitionHash, result.SnapshotID, string(wire), result.EnvelopeHash, result.PayloadHash, envelope.KeyFingerprint, result.Total, at, event)
	if err != nil {
		return nil, err
	}
	tag, err := t.Tx.Exec(ctx, `UPDATE activity_report_schedules SET next_due=$1,revision=$2,fence=$3,lease_owner=NULL,lease_until=NULL,claimed_due=NULL,changed_event_id=$4 WHERE actor_id=$5 AND schedule_id=$6 AND revision=$7 AND fence=$8 AND lease_owner=$9 AND claimed_due=$10 AND lease_until>clock_timestamp()`, next, claim.Revision+1, claim.Fence+1, event, t.Actor, claim.ScheduleID, claim.Revision, claim.Fence, claim.LeaseOwner, claim.Due)
	if err != nil {
		return nil, err
	}
	if tag.RowsAffected() != 1 {
		return nil, ErrRevision
	}
	if err = t.Tx.Commit(ctx); err != nil {
		return nil, err
	}
	return result, nil
}

const activityReportResultColumns = `result_id::text,schedule_id::text,due,claim_fence,definition_hash,snapshot_id::text,envelope_wire,envelope_hash,payload_hash,total_count,created_at,event_id::text`

func scanActivityReportScheduleResult(row pgx.Row) (*ActivityReportScheduleResult, error) {
	r := &ActivityReportScheduleResult{}
	var wire string
	err := row.Scan(&r.ID, &r.ScheduleID, &r.Due, &r.ClaimFence, &r.DefinitionHash, &r.SnapshotID, &wire, &r.EnvelopeHash, &r.PayloadHash, &r.Total, &r.CreatedAt, &r.EventID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if secure.Digest([]byte(wire)) != r.EnvelopeHash || json.Unmarshal([]byte(wire), &r.Envelope) != nil ||
		secure.Digest(r.Envelope.Payload) != r.PayloadHash || secure.VerifySignedAudit(&r.Envelope, secure.ActivityReportFormat) != nil {
		return nil, ErrIsolation
	}
	r.Due, r.CreatedAt = r.Due.UTC(), r.CreatedAt.UTC()
	return r, nil
}

func (s *Store) ActivityReportScheduleResult(ctx context.Context, scope Scope, scheduleID string, due time.Time) (*ActivityReportScheduleResult, error) {
	if !ValidID(scheduleID) || due.IsZero() || due.Nanosecond() != 0 {
		return nil, ErrExchangeInput
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	t, err := s.begin(ctx, scope, pgx.TxOptions{AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	if err = t.reportDefinitionAuthority(); err != nil {
		return nil, err
	}
	r, err := scanActivityReportScheduleResult(t.Tx.QueryRow(ctx, `SELECT `+activityReportResultColumns+` FROM activity_report_schedule_results WHERE actor_id=$1 AND schedule_id=$2 AND due=$3`, t.Actor, scheduleID, due))
	if err != nil {
		return nil, err
	}
	if err = t.Reauthorize(ctx); err != nil {
		return nil, err
	}
	if err = t.reportDefinitionAuthority(); err != nil {
		return nil, err
	}
	return r, t.Tx.Commit(ctx)
}

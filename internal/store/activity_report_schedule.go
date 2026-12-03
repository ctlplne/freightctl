package store

import (
	"context"
	"encoding/json"
	"errors"
	"time"
	"unicode/utf8"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/jackc/pgx/v5"
)

// This first report schedule profile uses a fixed UTC cadence. It deliberately
// records missed windows instead of silently counting them as successful runs.
type ActivityReportScheduleInput struct {
	RequestKey   string `json:"request_key"`
	DefinitionID string `json:"definition_id"`
	FirstDue     string `json:"first_due"`
	EverySeconds int64  `json:"every_seconds"`
	GraceSeconds int64  `json:"late_grace_seconds"`
}

type ActivityReportSchedule struct {
	ID string `json:"id"`
	ActivityReportScheduleInput
	Actor             string    `json:"actor_id"`
	InputHash         string    `json:"input_hash"`
	DefinitionHash    string    `json:"definition_hash"`
	State             string    `json:"state"`
	Revision          int64     `json:"revision"`
	AuthorityRevision int64     `json:"authority_revision"`
	NextDue           time.Time `json:"next_due"`
	Fence             int64     `json:"fence"`
	CreatedAt         time.Time `json:"created_at"`
	EventID           string    `json:"changed_event_id"`
}

type ActivityReportSchedulePage struct {
	Schedules []ActivityReportSchedule `json:"schedules"`
	Next      string                   `json:"next,omitempty"`
}

func NormalizeActivityReportSchedule(input ActivityReportScheduleInput) (ActivityReportScheduleInput, error) {
	if !reportDefinitionKey.MatchString(input.RequestKey) || !ValidID(input.DefinitionID) ||
		input.EverySeconds < 60 || input.EverySeconds > 366*24*3600 ||
		input.GraceSeconds < 1 || input.GraceSeconds >= input.EverySeconds || input.GraceSeconds > 24*3600 {
		return ActivityReportScheduleInput{}, ErrExchangeInput
	}
	first, err := auditHistoryTime(input.FirstDue)
	if err != nil || first.Nanosecond() != 0 || input.FirstDue != first.Format(time.RFC3339) {
		return ActivityReportScheduleInput{}, ErrExchangeInput
	}
	return input, nil
}

// DecodeActivityReportSchedule accepts one bounded strict JSON schedule plan.
func DecodeActivityReportSchedule(raw []byte) (*ActivityReportScheduleInput, error) {
	var d ActivityReportScheduleInput
	if !utf8.Valid(raw) || decodeExchangeJSONBound(raw, &d, 8<<10) != nil {
		return nil, ErrExchangeInput
	}
	n, err := NormalizeActivityReportSchedule(d)
	return &n, err
}

// DecodeActivityReportScheduleRevision reads the expected revision that a
// pause or resume must still match when it commits.
func DecodeActivityReportScheduleRevision(raw []byte) (int64, error) {
	var d struct {
		ExpectedRevision int64 `json:"expected_revision"`
	}
	if !utf8.Valid(raw) || decodeExchangeJSONBound(raw, &d, 256) != nil || d.ExpectedRevision < 1 {
		return 0, ErrExchangeInput
	}
	return d.ExpectedRevision, nil
}

// ActivityReportScheduleDue returns the earliest still-eligible due instant.
// If windows expired, missed is the exact number to record before advancing.
// A due run receives its own fixed [due-window,due) selectors.
func ActivityReportScheduleDue(input ActivityReportScheduleInput, due, now time.Time) (next time.Time, missed int64, run bool, err error) {
	input, err = NormalizeActivityReportSchedule(input)
	if err != nil || due.IsZero() || now.IsZero() {
		return time.Time{}, 0, false, ErrExchangeInput
	}
	first, _ := time.Parse(time.RFC3339, input.FirstDue)
	due = due.UTC()
	now = now.UTC()
	if due.Nanosecond() != 0 || due.Before(first) || (due.Unix()-first.Unix())%input.EverySeconds != 0 {
		return time.Time{}, 0, false, ErrExchangeInput
	}
	if now.Before(due) {
		return due, 0, false, nil
	}
	if !now.After(due.Add(time.Duration(input.GraceSeconds) * time.Second)) {
		return due, 0, true, nil
	}
	cutoff := now.Add(-time.Duration(input.GraceSeconds) * time.Second)
	deltaSeconds := cutoff.Unix() - due.Unix()
	missed = deltaSeconds / input.EverySeconds
	if deltaSeconds%input.EverySeconds != 0 || cutoff.Nanosecond() != 0 {
		missed++
	}
	if missed < 1 {
		missed = 1
	}
	return time.Unix(due.Unix()+missed*input.EverySeconds, 0).UTC(), missed, false, nil
}

const activityReportScheduleColumns = `schedule_id::text,actor_id::text,input_wire,input_hash,definition_hash,state,revision,authority_revision,next_due,fence,created_at,changed_event_id::text`

func scanActivityReportSchedule(row pgx.Row) (*ActivityReportSchedule, error) {
	s := &ActivityReportSchedule{}
	var wire string
	err := row.Scan(&s.ID, &s.Actor, &wire, &s.InputHash, &s.DefinitionHash, &s.State, &s.Revision,
		&s.AuthorityRevision, &s.NextDue, &s.Fence, &s.CreatedAt, &s.EventID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if json.Unmarshal([]byte(wire), &s.ActivityReportScheduleInput) != nil || secure.Digest([]byte(wire)) != s.InputHash {
		return nil, ErrIsolation
	}
	if _, err = NormalizeActivityReportSchedule(s.ActivityReportScheduleInput); err != nil {
		return nil, ErrIsolation
	}
	s.NextDue, s.CreatedAt = s.NextDue.UTC(), s.CreatedAt.UTC()
	return s, nil
}

func (s *Store) CreateActivityReportSchedule(ctx context.Context, scope Scope, input ActivityReportScheduleInput) (*ActivityReportSchedule, error) {
	d, err := NormalizeActivityReportSchedule(input)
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
	if _, err = t.Tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, scope.Tenant+":"+scope.Partner+":"+t.Actor+":report-schedule:"+d.RequestKey); err != nil {
		return nil, err
	}
	prior, err := scanActivityReportSchedule(t.Tx.QueryRow(ctx, `SELECT `+activityReportScheduleColumns+` FROM activity_report_schedules WHERE actor_id=$1 AND request_key=$2`, t.Actor, d.RequestKey))
	if err == nil {
		if prior.InputHash != hash {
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
	definition, err := scanActivityReportDefinition(t.Tx.QueryRow(ctx, `SELECT `+reportDefinitionColumns+` FROM activity_report_definitions WHERE actor_id=$1 AND definition_id=$2`, t.Actor, d.DefinitionID))
	if err != nil {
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
	first, _ := time.Parse(time.RFC3339, d.FirstDue)
	result := &ActivityReportSchedule{ID: secure.NewID(), ActivityReportScheduleInput: d, Actor: t.Actor,
		InputHash: hash, DefinitionHash: definition.Hash, State: "active", Revision: 1, AuthorityRevision: t.AuthorityRevision,
		NextDue: first, Fence: 0, CreatedAt: at}
	event, err := t.Append(ctx, "ActivityReportScheduleCreated", result.ID, map[string]any{
		"input": d, "input_hash": hash, "definition_hash": definition.Hash,
		"authority_revision": result.AuthorityRevision, "created_at_us": at.UnixMicro(), "next_due_us": first.UnixMicro(),
		"revision": result.Revision, "state": result.State, "fence": result.Fence,
	})
	if err != nil {
		return nil, err
	}
	result.EventID = event
	_, err = t.Tx.Exec(ctx, `INSERT INTO activity_report_schedules(tenant_id,partner_id,actor_id,schedule_id,request_key,input_wire,input_hash,definition_id,definition_hash,state,revision,authority_revision,next_due,fence,created_at,changed_event_id) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)`, scope.Tenant, scope.Partner, t.Actor, result.ID, d.RequestKey, string(wire), hash, d.DefinitionID, definition.Hash, result.State, result.Revision, result.AuthorityRevision, result.NextDue, result.Fence, result.CreatedAt, event)
	if err != nil {
		return nil, err
	}
	return result, t.Tx.Commit(ctx)
}

func (s *Store) ActivityReportSchedule(ctx context.Context, scope Scope, id string) (*ActivityReportSchedule, error) {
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
	result, err := scanActivityReportSchedule(t.Tx.QueryRow(ctx, `SELECT `+activityReportScheduleColumns+` FROM activity_report_schedules WHERE actor_id=$1 AND schedule_id=$2`, t.Actor, id))
	if err != nil {
		return nil, err
	}
	if err = t.Reauthorize(ctx); err != nil {
		return nil, err
	}
	if err = t.reportDefinitionAuthority(); err != nil {
		return nil, err
	}
	return result, t.Tx.Commit(ctx)
}

func (s *Store) ActivityReportSchedules(ctx context.Context, scope Scope, after string, limit int) (*ActivityReportSchedulePage, error) {
	if (after != "" && !ValidID(after)) || limit < 1 || limit > 100 {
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
	rows, err := t.Tx.Query(ctx, `SELECT `+activityReportScheduleColumns+` FROM activity_report_schedules WHERE actor_id=$1 AND ($2='' OR schedule_id>nullif($2,'')::uuid) ORDER BY schedule_id LIMIT $3`, t.Actor, after, limit+1)
	if err != nil {
		return nil, err
	}
	page := &ActivityReportSchedulePage{Schedules: []ActivityReportSchedule{}}
	for rows.Next() {
		item, e := scanActivityReportSchedule(rows)
		if e != nil {
			rows.Close()
			return nil, e
		}
		if len(page.Schedules) == limit {
			page.Next = page.Schedules[len(page.Schedules)-1].ID
			break
		}
		page.Schedules = append(page.Schedules, *item)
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

func (s *Store) SetActivityReportScheduleState(ctx context.Context, scope Scope, id string, expectedRevision int64, active bool) (*ActivityReportSchedule, error) {
	if !ValidID(id) || expectedRevision < 1 {
		return nil, ErrExchangeInput
	}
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
	item, err := scanActivityReportSchedule(t.Tx.QueryRow(ctx, `SELECT `+activityReportScheduleColumns+` FROM activity_report_schedules WHERE actor_id=$1 AND schedule_id=$2 FOR UPDATE`, t.Actor, id))
	if err != nil {
		return nil, err
	}
	if item.Revision != expectedRevision {
		return nil, ErrRevision
	}
	want := "paused"
	kind := "ActivityReportSchedulePaused"
	if active {
		want = "active"
		kind = "ActivityReportScheduleResumed"
	}
	if item.State == want {
		return nil, ErrState
	}
	if err = t.Reauthorize(ctx); err != nil {
		return nil, err
	}
	if err = t.reportDefinitionAuthority(); err != nil {
		return nil, err
	}
	item.Revision++
	item.Fence++
	item.State = want
	if active {
		item.AuthorityRevision = t.AuthorityRevision
	}
	event, err := t.Append(ctx, kind, item.ID, map[string]any{
		"old_revision": expectedRevision, "revision": item.Revision, "state": want, "next_due_us": item.NextDue.UnixMicro(),
		"authority_revision": item.AuthorityRevision, "fence": item.Fence,
	})
	if err != nil {
		return nil, err
	}
	item.EventID = event
	tag, err := t.Tx.Exec(ctx, `UPDATE activity_report_schedules SET state=$1,revision=$2,authority_revision=$3,fence=$4,lease_owner=NULL,lease_until=NULL,claimed_due=NULL,changed_event_id=$5 WHERE actor_id=$6 AND schedule_id=$7 AND revision=$8`, want, item.Revision, item.AuthorityRevision, item.Fence, event, t.Actor, id, expectedRevision)
	if err != nil {
		return nil, err
	}
	if tag.RowsAffected() != 1 {
		return nil, ErrRevision
	}
	return item, t.Tx.Commit(ctx)
}

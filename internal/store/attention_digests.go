package store

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/jackc/pgx/v5"
)

// Attention digests (migration 158): an account's own Attention list mailed
// to it on a cadence, as counts only.
//
// ELI5: the Attention tab is a to-do list you must open to read. A digest
// is a note through the letterbox: every few hours, if anything on your
// list needs you, the digest worker mails you how many things are in each
// part of it, never what they are, and you open freightctl to act.

// ErrDigestInput refuses a malformed digest or run outcome.
var ErrDigestInput = errors.New("invalid attention digest")

// Digest bounds: look ahead one hour to ninety days, mail every hour to
// once a week.
const (
	MinDigestHorizon = 3600
	MaxDigestHorizon = 90 * 86400
	MinDigestEvery   = 3600
	MaxDigestEvery   = 7 * 86400
)

// AttentionDigestInput creates one digest. Mail names the operator's relay
// and the one recipient, as for file notifications by mail.
type AttentionDigestInput struct {
	ID             string            `json:"digest_id"`
	Mail           *NotificationMail `json:"mail"`
	HorizonSeconds int               `json:"horizon_seconds"`
	EverySeconds   int               `json:"every_seconds"`
	// Sections, when given, are the only Attention sections the digest
	// counts and mails; none means every section the account can read.
	Sections []string `json:"sections,omitempty"`
}

// AttentionSectionKinds are the Attention list's sections in the order it
// lists them; a digest's chosen sections are kept in this order.
var AttentionSectionKinds = []string{"credential_expiry", "report_schedule_overdue", "report_windows_missed", "delivery_attention", "held_files",
	"collection_missing", "arrival_missing", "partner_certificate_expiry", "guest_registration_requests", "accounts_stopping", "stop_notices_failed", StorageNearLimit}

// digestSections checks a digest's chosen sections (known, not repeated)
// and puts them in the Attention list's order; none stays none.
func digestSections(chosen []string) ([]string, bool) {
	if len(chosen) == 0 {
		return nil, true
	}
	seen := map[string]bool{}
	for _, kind := range chosen {
		if seen[kind] || !slices.Contains(AttentionSectionKinds, kind) {
			return nil, false
		}
		seen[kind] = true
	}
	ordered := make([]string, 0, len(chosen))
	for _, kind := range AttentionSectionKinds {
		if seen[kind] {
			ordered = append(ordered, kind)
		}
	}
	return ordered, true
}

type AttentionDigestRun struct {
	ID         string    `json:"run_id"`
	WindowAt   time.Time `json:"window_at"`
	State      string    `json:"state"`
	Attempts   int       `json:"attempts"`
	LastStatus *int      `json:"last_status"`
	LastError  *string   `json:"last_error"`
	Items      *int      `json:"items"`
}

// AttentionDigest is one digest as its owner sees it, with its latest runs.
type AttentionDigest struct {
	ID             string `json:"digest_id"`
	To             string `json:"to"`
	MailSHA256     string `json:"mail_sha256"`
	HorizonSeconds int    `json:"horizon_seconds"`
	EverySeconds   int    `json:"every_seconds"`
	// Sections are the only sections it mails; empty means all it can read.
	Sections  []string             `json:"sections,omitempty"`
	NextDueAt time.Time            `json:"next_due_at"`
	State     string               `json:"state"`
	Runs      []AttentionDigestRun `json:"recent_runs"`
}

// AttentionDigestJob is one claimed run: its window, the relay to send
// through, the look-ahead to read, and whether it is already superseded (its
// digest revoked, or a newer window queued after it).
type AttentionDigestJob struct {
	RunID          string
	DigestID       string
	WindowAt       time.Time
	Attempts       int
	Fence          int64
	Mail           *NotificationMail
	HorizonSeconds int
	// Sections, when any, are the only Attention sections this run counts.
	Sections   []string
	Superseded bool
}

// AttentionDigestOutcome is what one claim of a run ended in: sent (the
// relay accepted it), nothing_to_report (no mail: the list was empty),
// queued (retry at RetryAt), failed, or superseded.
type AttentionDigestOutcome struct {
	State   string
	Status  *int
	Error   *string
	Items   *int
	RetryAt *time.Time
}

// CreateAttentionDigest makes a digest for the calling account, due at
// once. Like a file notification by mail it configures an outbound relay,
// so only an administrator or a connections manager may. Repeating the
// same request answers the digest again.
func (s *Store) CreateAttentionDigest(ctx context.Context, scope Scope, in AttentionDigestInput) (*AttentionDigest, error) {
	sections, ok := digestSections(in.Sections)
	if !ok || !ValidID(in.ID) || !ValidNotificationMail(in.Mail) || in.HorizonSeconds < MinDigestHorizon || in.HorizonSeconds > MaxDigestHorizon ||
		in.EverySeconds < MinDigestEvery || in.EverySeconds > MaxDigestEvery {
		return nil, ErrDigestInput
	}
	mail, err := json.Marshal(in.Mail)
	if err != nil {
		return nil, ErrDigestInput
	}
	digest := secure.Digest(mail)
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	t, err := s.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	if !t.Has("admin") && !t.Has("connections_manage") {
		return nil, ErrForbidden
	}
	var owner, sha string
	var horizon, every int
	var stored []string
	err = t.Tx.QueryRow(ctx, `SELECT owner_actor_id::text,mail_sha256,horizon_seconds,every_seconds,sections FROM attention_digests WHERE digest_id=$1`, in.ID).Scan(&owner, &sha, &horizon, &every, &stored)
	if err == nil {
		if owner != t.Actor || sha != digest || horizon != in.HorizonSeconds || every != in.EverySeconds || !slices.Equal(stored, sections) {
			return nil, ErrConflict
		}
		d, err := t.attentionDigest(ctx, in.ID)
		if err != nil {
			return nil, err
		}
		return d, t.Tx.Commit(ctx)
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}
	payload := map[string]any{"digest_id": in.ID, "horizon_seconds": in.HorizonSeconds, "every_seconds": in.EverySeconds, "mail_sha256": digest}
	if sections != nil {
		payload["sections"] = sections
	}
	event, err := t.Append(ctx, "AttentionDigestCreated", in.ID, payload)
	if err != nil {
		return nil, err
	}
	if _, err = t.Tx.Exec(ctx, `INSERT INTO attention_digests(tenant_id,partner_id,digest_id,owner_actor_id,mail,mail_sha256,horizon_seconds,every_seconds,next_due_at,state,created_event_id,sections)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,clock_timestamp(),'active',$9,$10)`, t.Scope.Tenant, t.Scope.Partner, in.ID, t.Actor, mail, digest, in.HorizonSeconds, in.EverySeconds, event, sections); err != nil {
		return nil, constraintError(err)
	}
	d, err := t.attentionDigest(ctx, in.ID)
	if err != nil {
		return nil, err
	}
	return d, t.Tx.Commit(ctx)
}

func (t *Transaction) attentionDigest(ctx context.Context, id string) (*AttentionDigest, error) {
	d := &AttentionDigest{Runs: []AttentionDigestRun{}}
	err := t.Tx.QueryRow(ctx, `SELECT digest_id::text,mail->>'to',mail_sha256,horizon_seconds,every_seconds,sections,next_due_at,state FROM attention_digests WHERE digest_id=$1 AND owner_actor_id=$2`, id, t.Actor).
		Scan(&d.ID, &d.To, &d.MailSHA256, &d.HorizonSeconds, &d.EverySeconds, &d.Sections, &d.NextDueAt, &d.State)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	// Answers give instants in UTC, whatever zone the server runs in.
	d.NextDueAt = d.NextDueAt.UTC()
	rows, err := t.Tx.Query(ctx, `SELECT run_id::text,window_at,state,attempts,last_status,last_error,items FROM attention_digest_runs WHERE digest_id=$1 ORDER BY window_at DESC,run_id LIMIT 5`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var r AttentionDigestRun
		if err = rows.Scan(&r.ID, &r.WindowAt, &r.State, &r.Attempts, &r.LastStatus, &r.LastError, &r.Items); err != nil {
			return nil, err
		}
		r.WindowAt = r.WindowAt.UTC()
		d.Runs = append(d.Runs, r)
	}
	return d, rows.Err()
}

// AttentionDigests lists the calling account's own digests.
func (s *Store) AttentionDigests(ctx context.Context, scope Scope) ([]AttentionDigest, error) {
	t, err := s.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	rows, err := t.Tx.Query(ctx, `SELECT digest_id::text FROM attention_digests WHERE owner_actor_id=$1 ORDER BY digest_id`, t.Actor)
	if err != nil {
		return nil, err
	}
	var ids []string
	for rows.Next() {
		var id string
		if err = rows.Scan(&id); err != nil {
			rows.Close()
			return nil, err
		}
		ids = append(ids, id)
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		return nil, err
	}
	out := []AttentionDigest{}
	for _, id := range ids {
		d, err := t.attentionDigest(ctx, id)
		if err != nil {
			return nil, err
		}
		out = append(out, *d)
	}
	return out, t.Tx.Commit(ctx)
}

// RevokeAttentionDigest stops a digest of the calling account: no new
// window is queued, and a run already queued is superseded, not sent.
func (s *Store) RevokeAttentionDigest(ctx context.Context, scope Scope, id string) error {
	if !ValidID(id) {
		return ErrDigestInput
	}
	t, err := s.Begin(ctx, scope)
	if err != nil {
		return err
	}
	defer t.Tx.Rollback(ctx)
	var state string
	if err = t.Tx.QueryRow(ctx, `SELECT state FROM attention_digests WHERE digest_id=$1 AND owner_actor_id=$2 FOR UPDATE`, id, t.Actor).Scan(&state); errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	} else if err != nil {
		return err
	}
	if state != "active" {
		return t.Tx.Commit(ctx)
	}
	event, err := t.Append(ctx, "AttentionDigestRevoked", id, map[string]any{"digest_id": id})
	if err != nil {
		return err
	}
	if _, err = t.Tx.Exec(ctx, `UPDATE attention_digests SET state='revoked',revoked_event_id=$2 WHERE digest_id=$1`, id, event); err != nil {
		return constraintError(err)
	}
	return t.Tx.Commit(ctx)
}

// TickAttentionDigests queues the current window of each of the calling
// account's active digests that is due, and moves each to its next window
// after now. Windows nobody ran are not backfilled: a digest idle for a
// week queues one run, not a week of them. While the partner's automation
// is paused (migration 173) nothing is queued; the first tick after the
// resume queues one run.
func (s *Store) TickAttentionDigests(ctx context.Context, scope Scope) (int, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	t, err := s.Begin(ctx, scope)
	if err != nil {
		return 0, err
	}
	defer t.Tx.Rollback(ctx)
	rows, err := t.Tx.Query(ctx, `SELECT digest_id::text,next_due_at FROM attention_digests WHERE owner_actor_id=$1 AND state='active' AND next_due_at<=clock_timestamp()
		AND NOT freightctl_partner_automation_paused(tenant_id,partner_id) ORDER BY next_due_at,digest_id FOR UPDATE`, t.Actor)
	if err != nil {
		return 0, err
	}
	type due struct {
		id     string
		window time.Time
	}
	var list []due
	for rows.Next() {
		var d due
		if err = rows.Scan(&d.id, &d.window); err != nil {
			rows.Close()
			return 0, err
		}
		list = append(list, d)
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		return 0, err
	}
	for _, d := range list {
		run := secure.NewID()
		window := d.window.UTC().Format("2006-01-02T15:04:05.000000Z")
		event, err := t.Append(ctx, "AttentionDigestDue", run, map[string]any{"run_id": run, "digest_id": d.id, "window_at": window})
		if err != nil {
			return 0, err
		}
		if _, err = t.Tx.Exec(ctx, `INSERT INTO attention_digest_runs(tenant_id,partner_id,run_id,digest_id,window_at,state,created_event_id) VALUES($1,$2,$3,$4,$5,'queued',$6)`,
			t.Scope.Tenant, t.Scope.Partner, run, d.id, d.window, event); err != nil {
			return 0, constraintError(err)
		}
		if _, err = t.Tx.Exec(ctx, `UPDATE attention_digests SET next_due_at=next_due_at+make_interval(secs=>(floor(extract(epoch FROM (clock_timestamp()-next_due_at))/every_seconds)+1)*every_seconds) WHERE digest_id=$1`, d.id); err != nil {
			return 0, constraintError(err)
		}
	}
	return len(list), t.Tx.Commit(ctx)
}

// ClaimAttentionDigest leases the calling account's oldest due run for at
// most five minutes and raises its fence, so a second worker cannot send the
// same run and a late one cannot overwrite a newer outcome.
func (s *Store) ClaimAttentionDigest(ctx context.Context, scope Scope, lease time.Duration) (*AttentionDigestJob, error) {
	if lease < time.Second || lease > 5*time.Minute {
		return nil, ErrDigestInput
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	t, err := s.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	j := &AttentionDigestJob{}
	var mail []byte
	err = t.Tx.QueryRow(ctx, `SELECT r.run_id::text,r.digest_id::text,r.window_at,r.attempts,r.fence,d.mail,d.horizon_seconds,d.sections,
		d.state<>'active' OR EXISTS(SELECT 1 FROM attention_digest_runs n WHERE n.digest_id=r.digest_id AND n.window_at>r.window_at)
		FROM attention_digest_runs r JOIN attention_digests d USING(tenant_id,partner_id,digest_id)
		WHERE d.owner_actor_id=$1 AND r.state='queued' AND r.next_attempt_at<=clock_timestamp() AND (r.lease_until IS NULL OR r.lease_until<=clock_timestamp())
		ORDER BY r.next_attempt_at,r.window_at LIMIT 1 FOR UPDATE OF r SKIP LOCKED`, t.Actor).
		Scan(&j.RunID, &j.DigestID, &j.WindowAt, &j.Attempts, &j.Fence, &mail, &j.HorizonSeconds, &j.Sections, &j.Superseded)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	j.Mail = &NotificationMail{}
	if json.Unmarshal(mail, j.Mail) != nil || !ValidNotificationMail(j.Mail) {
		return nil, ErrState
	}
	j.Fence++
	if _, err = t.Tx.Exec(ctx, `UPDATE attention_digest_runs SET fence=$2,lease_until=clock_timestamp()+make_interval(secs=>$3) WHERE run_id=$1`, j.RunID, j.Fence, lease.Seconds()); err != nil {
		return nil, constraintError(err)
	}
	return j, t.Tx.Commit(ctx)
}

// FinishAttentionDigest records one claim's outcome under the job's fence,
// with its event, in one transaction. ErrConflict means the lease was lost.
func (s *Store) FinishAttentionDigest(ctx context.Context, scope Scope, j *AttentionDigestJob, o AttentionDigestOutcome) error {
	attempts := j.Attempts
	kind := map[string]string{"queued": "AttentionDigestAttemptFailed", "sent": "AttentionDigestSent", "nothing_to_report": "AttentionDigestNothingToReport",
		"failed": "AttentionDigestFailed", "superseded": "AttentionDigestSuperseded"}[o.State]
	switch o.State {
	case "queued", "sent", "failed":
		attempts++
	case "nothing_to_report", "superseded":
	default:
		return ErrDigestInput
	}
	if o.Error != nil && (len(*o.Error) > 256 || *o.Error == "") || (o.State == "queued") != (o.RetryAt != nil) {
		return ErrDigestInput
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	t, err := s.Begin(ctx, scope)
	if err != nil {
		return err
	}
	defer t.Tx.Rollback(ctx)
	event, err := t.Append(ctx, kind, j.RunID, map[string]any{"run_id": j.RunID, "state": o.State, "attempts": attempts, "status": o.Status, "error": o.Error, "items": o.Items})
	if err != nil {
		return err
	}
	tag, err := t.Tx.Exec(ctx, `UPDATE attention_digest_runs SET state=$3,attempts=$4,last_status=$5,last_error=$6,items=$7,outcome_event_id=$8,lease_until=NULL,
		next_attempt_at=coalesce($9::timestamptz,next_attempt_at) WHERE run_id=$1 AND fence=$2 AND state='queued'`,
		j.RunID, j.Fence, o.State, attempts, o.Status, o.Error, o.Items, event, o.RetryAt)
	if err != nil {
		return constraintError(err)
	}
	if tag.RowsAffected() != 1 {
		return ErrConflict
	}
	return t.Tx.Commit(ctx)
}

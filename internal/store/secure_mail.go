package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// Secure mail attempts (111_secure_mail.sql). One attempt is one try at
// handing a recipient the links to a message's attachments through the
// operator's relay. It names the share links it issued; it ends "sent" when
// the relay accepted the notification, or "recalled" with every one of its
// links recalled. Link secrets are never stored: a failed try is replaced by
// a new one with new links.

var ErrSecureMailInput = errors.New("invalid secure mail attempt")

type SecureMailAttempt struct {
	ID             string     `json:"id"`
	MessageSHA256  string     `json:"message_sha256"`
	Attempt        int        `json:"attempt"`
	Sender         string     `json:"sender"`
	Recipient      string     `json:"recipient"`
	ShareIDs       []string   `json:"share_ids"`
	NotificationID string     `json:"notification_id"`
	State          string     `json:"state"`
	Outcome        string     `json:"outcome"`
	CreatedAt      time.Time  `json:"created_at"`
	SettledAt      *time.Time `json:"settled_at,omitempty"`
}

// secureMailStarted is the exact start event payload the database rebuilds
// from the row (freightctl_secure_mail_started).
type secureMailStarted struct {
	AttemptID      string   `json:"attempt_id"`
	MessageSHA256  string   `json:"message_sha256"`
	Attempt        int      `json:"attempt"`
	Sender         string   `json:"sender"`
	Recipient      string   `json:"recipient"`
	ShareIDs       []string `json:"share_ids"`
	NotificationID string   `json:"notification_id"`
}

type secureMailSettled struct {
	AttemptID string `json:"attempt_id"`
	State     string `json:"state"`
	Outcome   string `json:"outcome"`
}

// SecureMailOutcomes are the reasons an attempt's links were recalled.
var SecureMailOutcomes = map[string]bool{"relay_refused": true, "relay_unavailable": true, "relay_ambiguous": true, "link_unavailable": true, "superseded": true}

const secureMailColumns = `attempt_id::text,message_sha256,attempt,sender,recipient,share_ids::text[],notification_id,state,outcome,created_at,settled_at`

func scanSecureMail(row pgx.Row) (*SecureMailAttempt, error) {
	var a SecureMailAttempt
	if err := row.Scan(&a.ID, &a.MessageSHA256, &a.Attempt, &a.Sender, &a.Recipient, &a.ShareIDs, &a.NotificationID, &a.State, &a.Outcome, &a.CreatedAt, &a.SettledAt); err != nil {
		return nil, err
	}
	return &a, nil
}

// SecureMailAttempts lists this sender's attempts for one message, oldest
// first.
func (s *Store) SecureMailAttempts(ctx context.Context, scope Scope, messageSHA256 string) ([]SecureMailAttempt, error) {
	if !validHex64(messageSHA256) {
		return nil, ErrSecureMailInput
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	t, err := s.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	rows, err := t.Tx.Query(ctx, `SELECT `+secureMailColumns+` FROM secure_mail_attempts WHERE message_sha256=$1 ORDER BY attempt LIMIT 64`, messageSHA256)
	if err != nil {
		return nil, err
	}
	var out []SecureMailAttempt
	for rows.Next() {
		a, err := scanSecureMail(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		out = append(out, *a)
	}
	rows.Close()
	if rows.Err() != nil {
		return nil, rows.Err()
	}
	return out, t.Tx.Commit(ctx)
}

// StartSecureMail records the next attempt for a message, naming the fresh
// links it issued, with its event in the same transaction. The database
// refuses it while an earlier attempt is in flight or sent.
func (s *Store) StartSecureMail(ctx context.Context, scope Scope, messageSHA256, sender, recipient, notificationID string, shareIDs []string) (*SecureMailAttempt, error) {
	if !validHex64(messageSHA256) || len(shareIDs) < 1 || len(shareIDs) > 64 {
		return nil, ErrSecureMailInput
	}
	for _, id := range shareIDs {
		if !ValidID(id) {
			return nil, ErrSecureMailInput
		}
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	t, err := s.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	if err = t.Reauthorize(ctx); err != nil {
		return nil, err
	}
	// Serialize tries for one message so two sessions cannot both start.
	if _, err = t.Tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('secure-mail:'||$1,0))`, messageSHA256); err != nil {
		return nil, err
	}
	var prior int
	if err = t.Tx.QueryRow(ctx, `SELECT count(*) FROM secure_mail_attempts WHERE message_sha256=$1`, messageSHA256).Scan(&prior); err != nil {
		return nil, err
	}
	a := SecureMailAttempt{ID: secure.NewID(), MessageSHA256: messageSHA256, Attempt: prior + 1, Sender: sender, Recipient: recipient, ShareIDs: shareIDs, NotificationID: notificationID, State: "sending"}
	event, err := t.Append(ctx, "SecureMailAttemptStarted", a.ID, secureMailStarted{a.ID, a.MessageSHA256, a.Attempt, a.Sender, a.Recipient, a.ShareIDs, a.NotificationID})
	if err != nil {
		return nil, err
	}
	if err = t.Tx.QueryRow(ctx, `INSERT INTO secure_mail_attempts(tenant_id,partner_id,actor_id,attempt_id,message_sha256,attempt,sender,recipient,share_ids,notification_id,state,outcome,started_event_id)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9::uuid[],$10,'sending','',$11) RETURNING created_at`,
		t.Scope.Tenant, t.Scope.Partner, t.Actor, a.ID, a.MessageSHA256, a.Attempt, a.Sender, a.Recipient, a.ShareIDs, a.NotificationID, event).Scan(&a.CreatedAt); err != nil {
		return nil, constraintError(err)
	}
	return &a, t.Tx.Commit(ctx)
}

// SettleSecureMail ends an attempt once: "sent" with the relay's 250 reply,
// or "recalled" with a reason after every one of its links was recalled.
func (s *Store) SettleSecureMail(ctx context.Context, scope Scope, attemptID, state, outcome string) error {
	if !ValidID(attemptID) || !(state == "sent" && len(outcome) <= 512 && len(outcome) >= 4 && outcome[:4] == "250 " || state == "recalled" && SecureMailOutcomes[outcome]) {
		return ErrSecureMailInput
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	t, err := s.Begin(ctx, scope)
	if err != nil {
		return err
	}
	defer t.Tx.Rollback(ctx)
	event, err := t.Append(ctx, "SecureMailAttemptSettled", attemptID, secureMailSettled{attemptID, state, outcome})
	if err != nil {
		return err
	}
	tag, err := t.Tx.Exec(ctx, `UPDATE secure_mail_attempts SET state=$2,outcome=$3,settled_event_id=$4 WHERE attempt_id=$1 AND state='sending'`, attemptID, state, outcome, event)
	if err != nil {
		return constraintError(err)
	}
	if tag.RowsAffected() != 1 {
		return ErrState
	}
	return t.Tx.Commit(ctx)
}

// constraintError reports a refusal by the database guards or the one-live-
// attempt index as a conflict: another try for this message is in flight or
// already sent, or the links are no longer fresh.
func constraintError(err error) error {
	var pe *pgconn.PgError
	if errors.As(err, &pe) && (pe.Code == "23514" || pe.Code == "23505") {
		return fmt.Errorf("%w: %s", ErrConflict, pe.Message)
	}
	return err
}

func validHex64(v string) bool {
	if len(v) != 64 {
		return false
	}
	for _, c := range v {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

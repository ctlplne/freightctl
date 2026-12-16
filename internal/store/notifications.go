package store

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/vpath"
	"github.com/jackc/pgx/v5"
)

// ErrNotificationInput reports an invalid subscription or outcome.
var ErrNotificationInput = errors.New("invalid notification subscription or outcome")

// NotificationSubscription is a doorbell on one folder (migration 118).
// Folder is in the subscriber's own view (relative to its namespace root).
type NotificationSubscription struct {
	ID             string                       `json:"subscription_id"`
	Folder         string                       `json:"folder"`
	Recursive      bool                         `json:"recursive"`
	FilenameRegex  string                       `json:"filename_regex"`
	Endpoint       *secure.NotificationEndpoint `json:"endpoint,omitempty"`
	Mail           *NotificationMail            `json:"mail,omitempty"`
	EndpointSHA256 string                       `json:"endpoint_sha256,omitempty"`
	State          string                       `json:"state,omitempty"`
}

// NotificationMail sends each notification as one plain-text message to
// one recipient through a relay: a fixed address and the TLS name and CA
// it must present (implicit TLS, or STARTTLS on submission), optionally
// signing in with AUTH PLAIN (password by reference, pinned by SHA-256).
type NotificationMail struct {
	Address           string `json:"address"`
	ServerName        string `json:"server_name"`
	CAReference       string `json:"ca_reference"`
	CASHA256          string `json:"ca_sha256"`
	StartTLS          bool   `json:"starttls"`
	User              string `json:"user"`
	PasswordReference string `json:"password_reference"`
	PasswordSHA256    string `json:"password_sha256"`
	From              string `json:"from"`
	To                string `json:"to"`
}

var notificationMailAddress = regexp.MustCompile(`^[A-Za-z0-9!#$%&'*+/=?^_{|}~-]+(\.[A-Za-z0-9!#$%&'*+/=?^_{|}~-]+)*@[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)

// ValidNotificationMail checks a mail channel's shape (references are
// opened only when sending).
func ValidNotificationMail(m *NotificationMail) bool {
	if m == nil || !secure.ValidHTTPSPeer(m.Address, m.ServerName) || !sha256Hex.MatchString(m.CASHA256) ||
		!validReference(m.CAReference) || len(m.From) > 254 || len(m.To) > 254 ||
		!notificationMailAddress.MatchString(m.From) || !notificationMailAddress.MatchString(m.To) {
		return false
	}
	if m.User == "" {
		return m.PasswordReference == "" && m.PasswordSHA256 == ""
	}
	return len(m.User) <= 256 && !strings.ContainsAny(m.User, "\x00\r\n") && validReference(m.PasswordReference) &&
		m.PasswordReference != m.CAReference && sha256Hex.MatchString(m.PasswordSHA256)
}

func validReference(ref string) bool {
	return len(ref) > 1 && len(ref) <= 1024 && filepath.IsAbs(ref) && filepath.Clean(ref) == ref && !strings.ContainsAny(ref, "\x00\r\n")
}

// channelDigest fingerprints whichever channel the subscription uses.
func (n *NotificationSubscription) channelDigest() string {
	if n.Endpoint != nil {
		return n.Endpoint.Digest()
	}
	b, _ := json.Marshal(n.Mail)
	return secure.Digest(b)
}

func (n *NotificationSubscription) validChannel() bool {
	return (n.Endpoint != nil) != (n.Mail != nil) && (n.Endpoint == nil || secure.ValidNotificationEndpoint(*n.Endpoint)) &&
		(n.Mail == nil || ValidNotificationMail(n.Mail))
}

// channelJSON is what the endpoint column holds.
func (n *NotificationSubscription) channelJSON() any {
	if n.Endpoint != nil {
		return n.Endpoint
	}
	return n.Mail
}

// decodeChannel fills Endpoint or Mail from the stored column.
func (n *NotificationSubscription) decodeChannel(raw []byte) error {
	var keys map[string]json.RawMessage
	if json.Unmarshal(raw, &keys) != nil {
		return ErrState
	}
	if _, mail := keys["to"]; mail {
		n.Mail = &NotificationMail{}
		return json.Unmarshal(raw, n.Mail)
	}
	n.Endpoint = &secure.NotificationEndpoint{}
	return json.Unmarshal(raw, n.Endpoint)
}

// NotificationJob is one claimed notification, held under a lease and fence.
type NotificationJob struct {
	ID             string                       `json:"notification_id"`
	SubscriptionID string                       `json:"subscription_id"`
	Subscription   string                       `json:"subscription_state"`
	Path           string                       `json:"path"`
	FileID         string                       `json:"file_id"`
	Size           int64                        `json:"size_bytes"`
	SHA256         string                       `json:"sha256"`
	PublishedAt    time.Time                    `json:"published_at"`
	Attempts       int                          `json:"attempts"`
	Fence          int64                        `json:"fence"`
	Endpoint       *secure.NotificationEndpoint `json:"-"`
	Mail           *NotificationMail            `json:"-"`
}

// NotificationOutcome is what one attempt established.
type NotificationOutcome struct {
	State   string    // queued (retry), delivered, failed, superseded or suppressed
	Status  *int      // receiver HTTP status, when one arrived
	Error   *string   // short reason, never receiver-controlled text
	RetryAt time.Time // for queued
}

// NotificationRecord is one row of a subscription's history.
type NotificationRecord struct {
	ID          string    `json:"notification_id"`
	Path        string    `json:"path"`
	FileID      string    `json:"file_id"`
	State       string    `json:"state"`
	Attempts    int       `json:"attempts"`
	LastStatus  *int      `json:"last_status,omitempty"`
	LastError   *string   `json:"last_error,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
	NextAttempt time.Time `json:"next_attempt_at"`
}

// NotificationStatus is a subscription with its counts and latest records.
type NotificationStatus struct {
	Subscription NotificationSubscription `json:"subscription"`
	Counts       map[string]int           `json:"counts"`
	Latest       []NotificationRecord     `json:"latest"`
}

func validNotificationRegex(value string) bool {
	if len(value) < 1 || len(value) > 256 {
		return false
	}
	_, err := regexp.Compile(value)
	return err == nil
}

func notificationView(root, actual string) string {
	view, err := vpath.Relative(root, actual)
	if err != nil {
		return ""
	}
	return view
}

// CreateNotificationSubscription registers a subscription for the calling
// account, which must be able to manage outbound connections and list the
// folder. Repeating the same subscription id with the same definition
// returns it; a different definition is a conflict.
func (s *Store) CreateNotificationSubscription(ctx context.Context, scope Scope, in NotificationSubscription) (*NotificationSubscription, error) {
	if !ValidID(in.ID) || !validNotificationRegex(in.FilenameRegex) || !in.validChannel() {
		return nil, ErrNotificationInput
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
	if !t.Has("admin") && !(t.Has("connections_manage") && t.Has("list")) {
		return nil, ErrForbidden
	}
	folder, err := vpath.Resolve(t.Root, in.Folder)
	if err != nil {
		return nil, ErrNotificationInput
	}
	if folder != "/" {
		if err = t.CheckAncestors(ctx, folder); err != nil {
			return nil, err
		}
		e, err := t.Entry(ctx, folder)
		if err != nil {
			return nil, err
		}
		if e.Kind != "dir" {
			return nil, ErrNotificationInput
		}
	}
	digest := in.channelDigest()
	var existing NotificationSubscription
	var actualFolder, owner string
	var channel []byte
	err = t.Tx.QueryRow(ctx, `SELECT folder,recursive,filename_regex,endpoint,endpoint_sha256,state,owner_actor_id::text FROM notification_subscriptions WHERE subscription_id=$1`, in.ID).
		Scan(&actualFolder, &existing.Recursive, &existing.FilenameRegex, &channel, &existing.EndpointSHA256, &existing.State, &owner)
	if err == nil {
		err = existing.decodeChannel(channel)
	}
	switch {
	case err == nil:
		if owner != t.Actor || actualFolder != folder || existing.Recursive != in.Recursive || existing.FilenameRegex != in.FilenameRegex || existing.EndpointSHA256 != digest {
			return nil, ErrConflict
		}
		existing.ID, existing.Folder = in.ID, notificationView(t.Root, actualFolder)
		return &existing, t.Tx.Commit(ctx)
	case !errors.Is(err, pgx.ErrNoRows):
		return nil, err
	}
	event, err := t.Append(ctx, "NotificationSubscriptionCreated", in.ID, map[string]any{
		"subscription_id": in.ID, "folder": folder, "recursive": in.Recursive, "filename_regex": in.FilenameRegex, "endpoint_sha256": digest})
	if err != nil {
		return nil, err
	}
	if _, err = t.Tx.Exec(ctx, `INSERT INTO notification_subscriptions(tenant_id,partner_id,subscription_id,owner_actor_id,folder,recursive,filename_regex,endpoint,endpoint_sha256,state,created_event_id)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,'active',$10)`, t.Scope.Tenant, t.Scope.Partner, in.ID, t.Actor, folder, in.Recursive, in.FilenameRegex, in.channelJSON(), digest, event); err != nil {
		return nil, constraintError(err)
	}
	if err = t.Tx.Commit(ctx); err != nil {
		return nil, err
	}
	out := in
	out.Folder, out.EndpointSHA256, out.State = notificationView(t.Root, folder), digest, "active"
	return &out, nil
}

// RevokeNotificationSubscription stops new notifications; queued ones are
// suppressed by the worker. Revoking a revoked subscription changes nothing.
func (s *Store) RevokeNotificationSubscription(ctx context.Context, scope Scope, id string) error {
	if !ValidID(id) {
		return ErrNotificationInput
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	t, err := s.Begin(ctx, scope)
	if err != nil {
		return err
	}
	defer t.Tx.Rollback(ctx)
	if err = t.Reauthorize(ctx); err != nil {
		return err
	}
	var state, owner string
	if err = t.Tx.QueryRow(ctx, `SELECT state,owner_actor_id::text FROM notification_subscriptions WHERE subscription_id=$1 FOR UPDATE`, id).Scan(&state, &owner); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		return err
	}
	if owner != t.Actor && !t.Has("admin") {
		return ErrNotFound
	}
	if state == "revoked" {
		return t.Tx.Commit(ctx)
	}
	event, err := t.Append(ctx, "NotificationSubscriptionRevoked", id, map[string]string{"subscription_id": id})
	if err != nil {
		return err
	}
	if _, err = t.Tx.Exec(ctx, `UPDATE notification_subscriptions SET state='revoked',revoked_event_id=$2 WHERE subscription_id=$1`, id, event); err != nil {
		return constraintError(err)
	}
	return t.Tx.Commit(ctx)
}

// ClaimNotification takes the next due notification of the calling
// account's subscriptions (optionally one subscription) under a lease of at
// most five minutes, raising its fence. It returns ErrNotFound when nothing
// is due.
func (s *Store) ClaimNotification(ctx context.Context, scope Scope, subscriptionID string, lease time.Duration) (*NotificationJob, error) {
	if (subscriptionID != "" && !ValidID(subscriptionID)) || lease < time.Second || lease > 5*time.Minute {
		return nil, ErrNotificationInput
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
	j := &NotificationJob{}
	var actual string
	var channel []byte
	err = t.Tx.QueryRow(ctx, `SELECT o.notification_id::text,o.subscription_id::text,s.state,o.path,o.file_id::text,f.size_bytes,f.sha256,e.happened_at,o.attempts,o.fence,s.endpoint
		FROM notification_outbox o JOIN notification_subscriptions s USING(tenant_id,partner_id,subscription_id)
		JOIN files f USING(tenant_id,partner_id,file_id)
		JOIN events e ON (e.tenant_id,e.partner_id,e.event_id)=(o.tenant_id,o.partner_id,o.publication_event_id)
		WHERE s.owner_actor_id=$1 AND ($2='' OR o.subscription_id::text=$2) AND o.state='queued' AND o.next_attempt_at<=clock_timestamp()
		AND (o.lease_until IS NULL OR o.lease_until<=clock_timestamp())
		ORDER BY o.next_attempt_at,o.created_at LIMIT 1 FOR UPDATE OF o SKIP LOCKED`, t.Actor, subscriptionID).
		Scan(&j.ID, &j.SubscriptionID, &j.Subscription, &actual, &j.FileID, &j.Size, &j.SHA256, &j.PublishedAt, &j.Attempts, &j.Fence, &channel)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	var sub NotificationSubscription
	if err = sub.decodeChannel(channel); err != nil {
		return nil, ErrState
	}
	j.Endpoint, j.Mail = sub.Endpoint, sub.Mail
	j.Fence++
	if _, err = t.Tx.Exec(ctx, `UPDATE notification_outbox SET fence=$2,lease_until=clock_timestamp()+make_interval(secs=>$3) WHERE notification_id=$1`, j.ID, j.Fence, lease.Seconds()); err != nil {
		return nil, constraintError(err)
	}
	if err = t.Tx.Commit(ctx); err != nil {
		return nil, err
	}
	j.Path = notificationView(t.Root, actual)
	return j, nil
}

// FinishNotification records one attempt's outcome under the job's fence,
// with its event, in one transaction. ErrConflict means the lease was lost.
func (s *Store) FinishNotification(ctx context.Context, scope Scope, j *NotificationJob, o NotificationOutcome) error {
	attempts := j.Attempts
	kind := map[string]string{"queued": "NotificationAttemptFailed", "delivered": "NotificationDelivered", "failed": "NotificationFailed",
		"superseded": "NotificationSuperseded", "suppressed": "NotificationSuppressed"}[o.State]
	switch o.State {
	case "queued", "delivered", "failed":
		attempts++
	case "superseded", "suppressed":
	default:
		return ErrNotificationInput
	}
	if o.Error != nil && (len(*o.Error) > 256 || *o.Error == "") {
		return ErrNotificationInput
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	t, err := s.Begin(ctx, scope)
	if err != nil {
		return err
	}
	defer t.Tx.Rollback(ctx)
	if err = t.Reauthorize(ctx); err != nil {
		return err
	}
	event, err := t.Append(ctx, kind, j.ID, map[string]any{"notification_id": j.ID, "state": o.State, "attempts": attempts, "status": o.Status, "error": o.Error})
	if err != nil {
		return err
	}
	var retry any
	if o.State == "queued" {
		retry = o.RetryAt
	}
	tag, err := t.Tx.Exec(ctx, `UPDATE notification_outbox SET state=$3,attempts=$4,last_status=$5,last_error=$6,outcome_event_id=$7,lease_until=NULL,
		next_attempt_at=coalesce($8::timestamptz,next_attempt_at) WHERE notification_id=$1 AND fence=$2 AND state='queued'`,
		j.ID, j.Fence, o.State, attempts, o.Status, o.Error, event, retry)
	if err != nil {
		return constraintError(err)
	}
	if tag.RowsAffected() != 1 {
		return ErrConflict
	}
	return t.Tx.Commit(ctx)
}

// NotificationSubscriptionStatus returns a subscription of the calling
// account with its counts by state and its 20 latest notifications.
func (s *Store) NotificationSubscriptionStatus(ctx context.Context, scope Scope, id string) (*NotificationStatus, error) {
	if !ValidID(id) {
		return nil, ErrNotificationInput
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	t, err := s.begin(ctx, scope, pgx.TxOptions{AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	out := &NotificationStatus{Counts: map[string]int{}}
	var folder, owner string
	var channel []byte
	sub := &out.Subscription
	err = t.Tx.QueryRow(ctx, `SELECT folder,recursive,filename_regex,endpoint,endpoint_sha256,state,owner_actor_id::text FROM notification_subscriptions WHERE subscription_id=$1`, id).
		Scan(&folder, &sub.Recursive, &sub.FilenameRegex, &channel, &sub.EndpointSHA256, &sub.State, &owner)
	if err == nil {
		err = sub.decodeChannel(channel)
	}
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && owner != t.Actor && !t.Has("admin")) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	sub.ID, sub.Folder = id, notificationView(t.Root, folder)
	rows, err := t.Tx.Query(ctx, `SELECT state,count(*) FROM notification_outbox WHERE subscription_id=$1 GROUP BY state`, id)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var state string
		var n int
		if err = rows.Scan(&state, &n); err != nil {
			rows.Close()
			return nil, err
		}
		out.Counts[state] = n
	}
	rows.Close()
	rows, err = t.Tx.Query(ctx, `SELECT notification_id::text,path,file_id::text,state,attempts,last_status,last_error,created_at,next_attempt_at FROM notification_outbox
		WHERE subscription_id=$1 ORDER BY created_at DESC,notification_id LIMIT 20`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var r NotificationRecord
		var actual string
		if err = rows.Scan(&r.ID, &actual, &r.FileID, &r.State, &r.Attempts, &r.LastStatus, &r.LastError, &r.CreatedAt, &r.NextAttempt); err != nil {
			return nil, err
		}
		r.Path = notificationView(t.Root, actual)
		r.CreatedAt, r.NextAttempt = r.CreatedAt.UTC(), r.NextAttempt.UTC()
		out.Latest = append(out.Latest, r)
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	return out, t.Tx.Commit(ctx)
}

// ListNotificationSubscriptions returns the calling account's
// subscriptions (every account's, for an administrator), newest first, at
// most 200.
func (s *Store) ListNotificationSubscriptions(ctx context.Context, scope Scope) ([]NotificationSubscription, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	t, err := s.begin(ctx, scope, pgx.TxOptions{AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	rows, err := t.Tx.Query(ctx, `SELECT s.subscription_id::text,s.folder,s.recursive,s.filename_regex,s.endpoint,s.endpoint_sha256,s.state
		FROM notification_subscriptions s JOIN events e ON (e.tenant_id,e.partner_id,e.event_id)=(s.tenant_id,s.partner_id,s.created_event_id)
		WHERE s.owner_actor_id=$1 OR $2 ORDER BY e.happened_at DESC,s.subscription_id LIMIT 200`, t.Actor, t.Has("admin"))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []NotificationSubscription{}
	for rows.Next() {
		var n NotificationSubscription
		var folder string
		var channel []byte
		if err = rows.Scan(&n.ID, &folder, &n.Recursive, &n.FilenameRegex, &channel, &n.EndpointSHA256, &n.State); err != nil {
			return nil, err
		}
		if err = n.decodeChannel(channel); err != nil {
			return nil, err
		}
		n.Folder = notificationView(t.Root, folder)
		out = append(out, n)
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	return out, t.Tx.Commit(ctx)
}

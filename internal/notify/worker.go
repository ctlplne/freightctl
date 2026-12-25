// Package notify carries file-published notifications from the outbox to
// subscribers' HTTPS endpoints (migration 118).
//
// ELI5: PostgreSQL writes a "ring the bell" card when a file lands in a
// watched folder. This worker picks up one card at a time, checks the file
// is still there and the subscriber may still see it, rings the bell (one
// signed HTTPS POST) and writes down the answer. If nobody answers it tries
// again later with the same card number, so a receiver that keeps the
// numbers it has seen handles each file once.
package notify

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/egress"
	"github.com/ctlplne/freightctl/internal/store"
)

// MaxAttempts bounds delivery attempts per notification (also enforced by
// PostgreSQL).
const MaxAttempts = 8

// Body is the JSON a receiver gets. It announces availability only: no file
// contents, and fetching the file is a separate, separately authorized step.
type Body struct {
	SchemaVersion  int       `json:"schema_version"`
	Type           string    `json:"type"`
	NotificationID string    `json:"notification_id"`
	SubscriptionID string    `json:"subscription_id"`
	TenantID       string    `json:"tenant_id"`
	PartnerID      string    `json:"partner_id"`
	Path           string    `json:"path"`
	FileID         string    `json:"file_id"`
	Size           int64     `json:"size_bytes"`
	SHA256         string    `json:"sha256"`
	PublishedAt    time.Time `json:"published_at"`
	Attempt        int       `json:"attempt"`
}

// Worker handles the calling account's own subscriptions.
type Worker struct {
	Custody      *custody.Service
	Scope        store.Scope
	Subscription string        // optional: only this subscription
	Lease        time.Duration // default 1 minute
	RetryBase    time.Duration // default 5 seconds; attempt n waits base*4^(n-1), at most 1 hour
	Post         func(context.Context, secure.NotificationEndpoint, string, []byte) (int, error)
}

// Result describes one handled notification.
type Result struct {
	ID     string `json:"notification_id"`
	Path   string `json:"path"`
	State  string `json:"state"`
	Status int    `json:"status,omitempty"`
}

func ptr[T any](v T) *T { return &v }

// Once handles at most one due notification. It returns store.ErrNotFound
// when nothing is due.
func (w *Worker) Once(ctx context.Context) (*Result, error) {
	lease, base, post := w.Lease, w.RetryBase, w.Post
	if lease == 0 {
		lease = time.Minute
	}
	if base == 0 {
		base = 5 * time.Second
	}
	if post == nil {
		post = secure.PostNotification
	}
	db := w.Custody.DB
	j, err := db.ClaimNotification(ctx, w.Scope, w.Subscription, lease)
	if err != nil {
		return nil, err
	}
	finish := func(o store.NotificationOutcome) (*Result, error) {
		r := &Result{ID: j.ID, Path: j.Path, State: o.State}
		if o.Status != nil {
			r.Status = *o.Status
		}
		return r, db.FinishNotification(ctx, w.Scope, j, o)
	}
	if j.Subscription != "active" {
		return finish(store.NotificationOutcome{State: "suppressed", Error: ptr("subscription_revoked")})
	}
	// Recheck now, under the subscriber's current authority: the file must
	// still be at that path and the subscriber must still be able to see it.
	entry, err := w.Custody.StatPath(ctx, w.Scope, j.Path)
	switch {
	case errors.Is(err, store.ErrForbidden):
		return finish(store.NotificationOutcome{State: "suppressed", Error: ptr("subscriber_cannot_list_path")})
	case errors.Is(err, store.ErrNotFound) || (err == nil && (entry.Kind != "file" || entry.FileID != j.FileID)):
		return finish(store.NotificationOutcome{State: "superseded", Error: ptr("path_no_longer_holds_file")})
	case err != nil:
		return nil, err
	}
	attempt := j.Attempts + 1
	body, err := json.Marshal(Body{SchemaVersion: 1, Type: "file.published", NotificationID: j.ID, SubscriptionID: j.SubscriptionID,
		TenantID: w.Scope.Tenant, PartnerID: w.Scope.Partner, Path: j.Path, FileID: j.FileID, Size: j.Size, SHA256: j.SHA256,
		PublishedAt: j.PublishedAt.UTC(), Attempt: attempt})
	if err != nil {
		return nil, err
	}
	if ctx, err = db.Connecting(ctx, w.Scope.Tenant); err != nil {
		return nil, err
	}
	var status int
	if j.Mail != nil {
		if err = egress.Check(ctx, j.Mail.Address); err == nil {
			var b Body
			_ = json.Unmarshal(body, &b)
			status, err = SendMail(ctx, j.Mail, b)
		}
	} else if err = egress.Check(ctx, j.Endpoint.Address); err == nil {
		status, err = post(ctx, *j.Endpoint, j.ID, body)
	}
	o := store.NotificationOutcome{}
	switch {
	case err == nil && status >= 200 && status <= 299:
		// HTTPS 2xx, or SMTP 250: the receiver (or relay) took it.
		o.State, o.Status = "delivered", ptr(status)
	case err == nil && j.Mail != nil && status >= 500:
		// SMTP 5xx: the relay refused for good.
		o.State, o.Status, o.Error = "failed", ptr(status), ptr("receiver_refused")
	case err == nil && j.Mail == nil && status != 408 && status != 425 && status != 429 && status < 500:
		// The receiver answered and refused: retrying the same request
		// cannot change its mind.
		o.State, o.Status, o.Error = "failed", ptr(status), ptr("receiver_refused")
	default:
		if err == nil {
			o.Status, o.Error = ptr(status), ptr("receiver_unavailable")
		} else {
			o.Error = ptr(unreached(err, "receiver_name_unknown", "no_response"))
		}
		o.State = "queued"
		if attempt >= MaxAttempts {
			o.State = "failed"
		} else {
			delay := base
			for i := 1; i < attempt && delay < time.Hour; i++ {
				delay *= 4
			}
			o.RetryAt = time.Now().Add(min(delay, time.Hour))
		}
	}
	return finish(o)
}

// Run handles due notifications until ctx ends, sleeping poll between empty
// passes.
func (w *Worker) Run(ctx context.Context, poll time.Duration, report func(*Result)) error {
	for {
		r, err := w.Once(ctx)
		switch {
		case err == nil:
			if report != nil {
				report(r)
			}
			continue
		case errors.Is(err, store.ErrNotFound), errors.Is(err, store.ErrConflict):
		default:
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(poll):
		}
	}
}

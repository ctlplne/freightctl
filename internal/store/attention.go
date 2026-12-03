package store

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
)

// Attention is a deterministic, permission-filtered list of things an
// operator should act on soon. It is computed from current rows at one
// database instant; it is not a log and never claims an item was handled.
type Attention struct {
	ObservedAt time.Time          `json:"observed_at"`
	Horizon    int64              `json:"horizon_seconds"`
	Sections   []AttentionSection `json:"sections"`
}

// A section the caller may not read is listed with Visible=false and no
// items, so a missing permission is never mistaken for "nothing to do".
type AttentionSection struct {
	Kind      string          `json:"kind"`
	Visible   bool            `json:"visible"`
	Items     []AttentionItem `json:"items"`
	Truncated bool            `json:"truncated"`
}

type AttentionItem struct {
	ResourceID string    `json:"resource_id"`
	Label      string    `json:"label,omitempty"`
	At         time.Time `json:"at"`
	Detail     string    `json:"detail"`
}

const attentionItems = 20

func (s *Store) Attention(ctx context.Context, scope Scope, horizon time.Duration) (*Attention, error) {
	if horizon < time.Hour || horizon > 90*24*time.Hour || horizon%time.Second != 0 {
		return nil, ErrLimit
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	t, err := s.begin(ctx, scope, pgx.TxOptions{AccessMode: pgx.ReadOnly, IsoLevel: pgx.RepeatableRead})
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	now, err := t.DatabaseTime(ctx)
	if err != nil {
		return nil, err
	}
	out := &Attention{ObservedAt: now.UTC(), Horizon: int64(horizon / time.Second)}
	read := func(kind string, visible bool, query string, args ...any) error {
		section := AttentionSection{Kind: kind, Visible: visible, Items: []AttentionItem{}}
		if visible {
			rows, err := t.Tx.Query(ctx, query, append(args, attentionItems+1)...)
			if err != nil {
				return err
			}
			for rows.Next() {
				var item AttentionItem
				if err = rows.Scan(&item.ResourceID, &item.Label, &item.At, &item.Detail); err != nil {
					rows.Close()
					return err
				}
				item.At = item.At.UTC()
				if len(section.Items) == attentionItems {
					section.Truncated = true
					continue
				}
				section.Items = append(section.Items, item)
			}
			rows.Close()
			if err = rows.Err(); err != nil {
				return err
			}
		}
		out.Sections = append(out.Sections, section)
		return nil
	}
	// Credentials that stop working inside the horizon, or already stopped
	// but are not revoked. An expired credential silently breaks a partner.
	if err = read("credential_expiry", t.requireAccountManager() == nil,
		`SELECT actor_id::text,account_label,expires_at,CASE WHEN expires_at<=$1::timestamptz THEN 'expired' ELSE 'expires_soon' END
		 FROM credentials WHERE revoked_at IS NULL AND expires_at IS NOT NULL AND expires_at<=$1::timestamptz+$2::bigint*interval '1 second'
		 ORDER BY expires_at,actor_id LIMIT $3`, now, int64(horizon/time.Second)); err != nil {
		return nil, err
	}
	// An active schedule whose due instant is past grace with no live lease
	// means no worker is running it: the next poll will record a missed window.
	if err = read("report_schedule_overdue", t.reportDefinitionAuthority() == nil,
		`SELECT schedule_id::text,'',next_due,CASE WHEN lease_owner IS NOT NULL THEN 'lease_expired' ELSE 'no_worker_claimed' END
		 FROM activity_report_schedules WHERE actor_id=$1 AND state='active'
		 AND next_due+(input_wire::jsonb->>'late_grace_seconds')::bigint*interval '1 second'<$2::timestamptz
		 AND (lease_owner IS NULL OR lease_until<=$2::timestamptz) ORDER BY next_due,schedule_id LIMIT $3`, t.Actor, now); err != nil {
		return nil, err
	}
	// Windows already journaled as missed inside the horizon, newest first.
	if err = read("report_windows_missed", t.reportDefinitionAuthority() == nil,
		`SELECT resource_id::text,'',happened_at,'missed '||(payload->>'missed')||' window(s)'
		 FROM events WHERE actor_id=$1 AND kind='ActivityReportScheduleWindowsMissed' AND happened_at>$2::timestamptz-$3::bigint*interval '1 second'
		 ORDER BY happened_at DESC,event_id LIMIT $4`, t.Actor, now, int64(horizon/time.Second)); err != nil {
		return nil, err
	}
	if err = t.Reauthorize(ctx); err != nil {
		return nil, err
	}
	return out, t.Tx.Commit(ctx)
}

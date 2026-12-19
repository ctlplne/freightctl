package store

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/jackc/pgx/v5"
)

// AutomationPause is one pause of a partner's automation (migration 173):
// while it is in force no schedule starts an occurrence and no agent
// schedule queues a job, and work already under way goes on.
type AutomationPause struct {
	ID         string     `json:"pause_id"`
	Reason     string     `json:"reason"`
	PausedBy   string     `json:"paused_by"`
	PausedAt   time.Time  `json:"paused_at"`
	ResumedBy  string     `json:"resumed_by,omitempty"`
	ResumedAt  *time.Time `json:"resumed_at,omitempty"`
	Replayed   bool       `json:"replayed,omitempty"`
	InForceNow bool       `json:"in_force"`
}

// AutomationDrain counts the partner's work still under way: in_flight
// finishes on its own; attention waits for a person.
type AutomationDrain struct {
	InFlight struct {
		WorkflowRuns int `json:"workflow_runs"`
		Deliveries   int `json:"deliveries"`
		Collections  int `json:"collections"`
		AgentJobs    int `json:"agent_jobs"`
	} `json:"in_flight"`
	Attention struct {
		WorkflowRuns int `json:"workflow_runs"`
		Deliveries   int `json:"deliveries"`
		Collections  int `json:"collections"`
	} `json:"attention"`
	Drained bool `json:"drained"`
}

// PartnerAutomation is where the partner's automation stands: the pause in
// force, if any, the latest pause otherwise, and for account managers the
// drain count.
type PartnerAutomation struct {
	Paused      bool             `json:"paused"`
	Pause       *AutomationPause `json:"pause,omitempty"`
	Drain       *AutomationDrain `json:"drain,omitempty"`
	ObservedAt  time.Time        `json:"observed_at"`
	ManagerView bool             `json:"manager_view"`
}

var ErrAutomationInput = errors.New("invalid automation pause")

// AutomationPauseID is the pause a key makes for a partner: pausing again
// with the same key is the same pause.
func AutomationPauseID(tenant, partner, key string) string {
	h := secure.Digest([]byte("freightctl-derived-automation-pause\x00" + strings.ToLower(tenant) + "\x00" + strings.ToLower(partner) + "\x00" + key))
	b := []byte(h[:32])
	b[12] = '8'                                                    // version 8: application-defined
	b[16] = "89ab"[strings.IndexByte("0123456789abcdef", b[16])%4] // RFC 9562 variant
	s := string(b)
	return s[:8] + "-" + s[8:12] + "-" + s[12:16] + "-" + s[16:20] + "-" + s[20:]
}

const automationPauseColumns = `pause_id::text,reason,paused_by::text,paused_at,coalesce(resumed_by::text,''),resumed_at`

func scanAutomationPause(row pgx.Row) (*AutomationPause, error) {
	p := &AutomationPause{}
	err := row.Scan(&p.ID, &p.Reason, &p.PausedBy, &p.PausedAt, &p.ResumedBy, &p.ResumedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	p.PausedAt = p.PausedAt.UTC()
	if p.ResumedAt != nil {
		at := p.ResumedAt.UTC()
		p.ResumedAt = &at
	}
	p.InForceNow = p.ResumedAt == nil
	return p, err
}

// AutomationPaused reports whether the partner's automation is paused, for
// schedules and agents to ask before starting anything.
func (t *Transaction) AutomationPaused(ctx context.Context) (bool, error) {
	var paused bool
	err := t.Tx.QueryRow(ctx, `SELECT freightctl_partner_automation_paused($1,$2)`, t.Scope.Tenant, t.Scope.Partner).Scan(&paused)
	return paused, err
}

// PausePartnerAutomation pauses the partner's automation. Only an account
// manager pauses; the same key answers the same pause (replayed), and
// another pause while one is in force is refused (ErrState).
func (s *Store) PausePartnerAutomation(ctx context.Context, scope Scope, key, reason string) (*AutomationPause, error) {
	if !ValidBrowserOperationKey(key) || !validFreezeReason(reason) {
		return nil, ErrAutomationInput
	}
	t, err := s.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	if err = t.Reauthorize(ctx); err != nil {
		return nil, err
	}
	if err = t.requireAccountManager(); err != nil {
		return nil, err
	}
	if _, err = t.Tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('automation-pause:'||$1||'/'||$2,0))`, t.Scope.Tenant, t.Scope.Partner); err != nil {
		return nil, err
	}
	id := AutomationPauseID(t.Scope.Tenant, t.Scope.Partner, key)
	if prior, err := scanAutomationPause(t.Tx.QueryRow(ctx, `SELECT `+automationPauseColumns+` FROM partner_automation_pauses WHERE pause_id=$1`, id)); err == nil {
		if prior.Reason != reason {
			return nil, ErrConflict
		}
		prior.Replayed = true
		return prior, t.Tx.Commit(ctx)
	} else if !errors.Is(err, ErrNotFound) {
		return nil, err
	}
	if paused, err := t.AutomationPaused(ctx); err != nil {
		return nil, err
	} else if paused {
		return nil, ErrState
	}
	event, err := t.Append(ctx, "PartnerAutomationPaused", id, map[string]string{"pause_id": id, "reason": reason})
	if err != nil {
		return nil, err
	}
	p, err := scanAutomationPause(t.Tx.QueryRow(ctx, `INSERT INTO partner_automation_pauses(tenant_id,partner_id,pause_id,reason,paused_by,paused_event_id)
		VALUES($1,$2,$3,$4,$5,$6) RETURNING `+automationPauseColumns, t.Scope.Tenant, t.Scope.Partner, id, reason, t.Actor, event))
	if err != nil {
		return nil, constraintError(err)
	}
	return p, t.Tx.Commit(ctx)
}

// ResumePartnerAutomation ends a pause. Resuming a pause again answers it
// (replayed).
func (s *Store) ResumePartnerAutomation(ctx context.Context, scope Scope, id string) (*AutomationPause, error) {
	if !ValidID(id) {
		return nil, ErrNotFound
	}
	t, err := s.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	if err = t.Reauthorize(ctx); err != nil {
		return nil, err
	}
	if err = t.requireAccountManager(); err != nil {
		return nil, err
	}
	current, err := scanAutomationPause(t.Tx.QueryRow(ctx, `SELECT `+automationPauseColumns+` FROM partner_automation_pauses WHERE pause_id=$1 FOR UPDATE`, id))
	if err != nil {
		return nil, err
	}
	if current.ResumedAt != nil {
		current.Replayed = true
		return current, t.Tx.Commit(ctx)
	}
	event, err := t.Append(ctx, "PartnerAutomationResumed", id, map[string]string{"pause_id": id})
	if err != nil {
		return nil, err
	}
	p, err := scanAutomationPause(t.Tx.QueryRow(ctx, `UPDATE partner_automation_pauses SET resumed_by=$2,resumed_event_id=$3,resumed_at=clock_timestamp()
		WHERE pause_id=$1 RETURNING `+automationPauseColumns, id, t.Actor, event))
	if err != nil {
		return nil, constraintError(err)
	}
	return p, t.Tx.Commit(ctx)
}

// PartnerAutomationStatus says whether the partner's automation is paused,
// with the pause in force or else the latest one. An account manager also
// gets the drain count across every account of the partner.
func (s *Store) PartnerAutomationStatus(ctx context.Context, scope Scope) (*PartnerAutomation, error) {
	t, err := s.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	out := &PartnerAutomation{}
	pause, err := scanAutomationPause(t.Tx.QueryRow(ctx, `SELECT `+automationPauseColumns+` FROM partner_automation_pauses
		ORDER BY (resumed_at IS NULL) DESC,paused_at DESC,pause_id LIMIT 1`))
	switch {
	case err == nil:
		out.Pause, out.Paused = pause, pause.ResumedAt == nil
	case !errors.Is(err, ErrNotFound):
		return nil, err
	}
	if t.requireAccountManager() == nil {
		// The reader that may count every account's work must still be the
		// isolated role migration 173 made, owning only the drain count.
		var safe bool
		if err = t.Tx.QueryRow(ctx, `SELECT freightctl_drain_reader_safe()`).Scan(&safe); err != nil {
			return nil, err
		}
		if !safe {
			return nil, ErrIsolation
		}
		var raw []byte
		if err = t.Tx.QueryRow(ctx, `SELECT freightctl_partner_drain($1,$2)`, t.Scope.Tenant, t.Scope.Partner).Scan(&raw); err != nil {
			return nil, err
		}
		drain := &AutomationDrain{}
		if err = json.Unmarshal(raw, drain); err != nil {
			return nil, err
		}
		in := drain.InFlight
		drain.Drained = in.WorkflowRuns == 0 && in.Deliveries == 0 && in.Collections == 0 && in.AgentJobs == 0
		out.Drain, out.ManagerView = drain, true
	}
	now, err := t.DatabaseTime(ctx)
	if err != nil {
		return nil, err
	}
	out.ObservedAt = now.UTC()
	if err = t.Reauthorize(ctx); err != nil {
		return nil, err
	}
	return out, t.Tx.Commit(ctx)
}

package store

import (
	"context"
	"errors"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
)

// RunTimeline is one workflow run's story in time order (GOAL §18): when its
// file was expected, when it arrived and was checked, when the run and each
// delivery step moved, as the journal recorded them. Think of the tracking
// page of a parcel: every scan in order, from "expected" to "delivered".
// Only fixed fields are shown (what happened, to which part, its state and
// reason), never a payload, path or credential.
type RunTimeline struct {
	RunID     string             `json:"run_id"`
	Expected  *RunExpectation    `json:"expected,omitempty"`
	Entries   []RunTimelineEntry `json:"entries"`
	Truncated bool               `json:"truncated,omitempty"`
}

// RunExpectation is the schedule occurrence a run was started for: the
// file was expected at due_at, and the run had until deadline_at.
type RunExpectation struct {
	ScheduleID   string    `json:"schedule_id"`
	OccurrenceID string    `json:"occurrence_id"`
	DueAt        time.Time `json:"due_at"`
	DeadlineAt   time.Time `json:"deadline_at"`
}

// RunTimelineEntry is one moment. Event is one of accepted, check, run,
// step_bound, encrypted, delivery or reconciliation; subject names the part
// it concerns: the source file, the run, or a step by its ordinal.
type RunTimelineEntry struct {
	At       time.Time `json:"at"`
	Event    string    `json:"event"`
	Subject  string    `json:"subject"`
	State    string    `json:"state,omitempty"`
	Reason   string    `json:"reason,omitempty"`
	Attempts int       `json:"attempts,omitempty"`
}

// The journal kinds a run's timeline shows, and their names in it.
var runTimelineKinds = map[string]string{
	"FileAccepted":                   "accepted",
	"FileCheckChanged":               "check",
	"WorkflowRunChanged":             "run",
	"WorkflowStepBound":              "step_bound",
	"DeliveryCiphertextPrepared":     "encrypted",
	"DeliveryTransitioned":           "delivery",
	"DeliveryReconciliationObserved": "reconciliation",
}

const maxRunTimelineEntries = 500

// RunTimeline reads the timeline of one of the caller's runs. The caller
// checks permission to read the run first.
func (t *Transaction) RunTimeline(ctx context.Context, runID string) (*RunTimeline, error) {
	if !ValidID(runID) {
		return nil, ErrNotFound
	}
	var fileID string
	if err := t.Tx.QueryRow(ctx, `SELECT file_id::text FROM workflow_runs WHERE run_id=$1`, runID).Scan(&fileID); errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	} else if err != nil {
		return nil, err
	}
	out := &RunTimeline{RunID: runID, Entries: []RunTimelineEntry{}}
	var e RunExpectation
	err := t.Tx.QueryRow(ctx, `SELECT o.schedule_id::text,o.occurrence_id::text,o.due_at,o.deadline_at FROM workflow_schedule_inputs i
		JOIN workflow_schedule_occurrences o ON (o.tenant_id,o.partner_id,o.occurrence_id)=(i.tenant_id,i.partner_id,i.occurrence_id)
		WHERE i.run_id=$1 ORDER BY o.due_at LIMIT 1`, runID).Scan(&e.ScheduleID, &e.OccurrenceID, &e.DueAt, &e.DeadlineAt)
	switch {
	case err == nil:
		e.DueAt, e.DeadlineAt = e.DueAt.UTC(), e.DeadlineAt.UTC()
		out.Expected = &e
	case !errors.Is(err, pgx.ErrNoRows):
		return nil, err
	}
	subjects := map[string]string{runID: "run", fileID: "source"}
	ids := []string{runID, fileID}
	rows, err := t.Tx.Query(ctx, `SELECT ordinal,delivery_id::text FROM workflow_steps WHERE run_id=$1 AND delivery_id IS NOT NULL`, runID)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var ordinal int
		var delivery string
		if err = rows.Scan(&ordinal, &delivery); err != nil {
			rows.Close()
			return nil, err
		}
		subjects[delivery] = "step " + strconv.Itoa(ordinal)
		ids = append(ids, delivery)
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		return nil, err
	}
	kinds := make([]string, 0, len(runTimelineKinds))
	for kind := range runTimelineKinds {
		kinds = append(kinds, kind)
	}
	// A check event names its file in the payload rather than as its
	// resource, so it is found by kind from the file's arrival on. A
	// delivery's reason is its observation's closed code, such as
	// receiver_host_key_changed, so a waiting step says why.
	rows, err = t.Tx.Query(ctx, `SELECT happened_at,kind,resource_id::text,coalesce(payload->>'state',''),
		coalesce(payload->>'reason',payload->>'code',CASE WHEN kind='DeliveryTransitioned' AND payload->'observation'->>'code'~'^[a-z0-9_]{1,80}$' THEN payload->'observation'->>'code' END,''),
		coalesce((payload->>'attempts')::int,0),coalesce((payload->>'ordinal')::int,0),event_id
		FROM events WHERE resource_id=ANY($1::uuid[]) AND kind=ANY($2::text[])
		UNION ALL
		SELECT happened_at,kind,$3::text,coalesce(payload->>'state',''),coalesce(payload->>'code',''),coalesce((payload->>'attempts')::int,0),0,event_id
		FROM events WHERE kind='FileCheckChanged' AND payload->>'file_id'=$3::text
		AND happened_at>=(SELECT min(a.happened_at) FROM events a WHERE a.resource_id=$5::uuid AND a.kind='FileAccepted')
		ORDER BY 1,8 LIMIT $4`, ids, kinds, fileID, maxRunTimelineEntries+1, fileID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var entry RunTimelineEntry
		var kind, resource, eventID string
		var ordinal int
		if err = rows.Scan(&entry.At, &kind, &resource, &entry.State, &entry.Reason, &entry.Attempts, &ordinal, &eventID); err != nil {
			return nil, err
		}
		entry.At, entry.Event, entry.Subject = entry.At.UTC(), runTimelineKinds[kind], subjects[resource]
		if kind == "WorkflowStepBound" {
			entry.Subject = "step " + strconv.Itoa(ordinal)
		}
		if len(out.Entries) == maxRunTimelineEntries {
			out.Truncated = true
			break
		}
		out.Entries = append(out.Entries, entry)
	}
	return out, rows.Err()
}

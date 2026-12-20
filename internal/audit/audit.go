// Package audit prepares scoped signed snapshots; it cannot execute transfers.
package audit

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
)

var ErrUnconfigured = errors.New("audit signing identity not configured")

type Service struct {
	DB                  *store.Store
	KeyFile             string
	MaxEvents, MaxBytes int
	sign                func(string, []byte) (*secure.SignedAudit, error)
	signReport          func(string, []byte, string) (*secure.SignedAudit, error)
}

func (s *Service) Export(ctx context.Context, scope store.Scope) (*secure.SignedAudit, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	maxEvents, maxBytes := s.MaxEvents, s.MaxBytes
	if maxEvents == 0 {
		maxEvents = 10000
	}
	if maxBytes == 0 {
		maxBytes = 8 << 20
	}
	snapshot, err := s.DB.SnapshotEvents(ctx, scope, maxEvents, maxBytes)
	if err != nil {
		return nil, err
	}
	if s.KeyFile == "" {
		return nil, ErrUnconfigured
	}
	var payload bytes.Buffer
	encoder := json.NewEncoder(&payload)
	encoder.SetEscapeHTML(false)
	if err = encoder.Encode(snapshot); err != nil {
		return nil, err
	}
	if payload.Len() > maxBytes {
		return nil, store.ErrLimit
	}
	sign := secure.SignAuditPayload
	if s.sign != nil {
		sign = s.sign
	}
	envelope, err := sign(s.KeyFile, payload.Bytes())
	if err != nil {
		return nil, err
	}
	// The snapshot's repeatable-read authorization may be stale now. Recheck live state.
	t, err := s.DB.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	if err = t.Require("audit_read"); err != nil {
		return nil, err
	}
	_, err = t.Append(ctx, "AuditSnapshotPrepared", snapshot.ID, map[string]any{"event_count": snapshot.EventCount, "snapshot_at": snapshot.At, "payload_sha256": secure.Digest(payload.Bytes()), "key_sha256_der": envelope.KeyFingerprint})
	if err != nil {
		return nil, err
	}
	if err = t.Reauthorize(ctx); err != nil {
		return nil, err
	}
	if err = t.Require("audit_read"); err != nil {
		return nil, err
	}
	if err = t.Tx.Commit(ctx); err != nil {
		return nil, err
	}
	return envelope, nil
}

// AuditSegment is the signed payload of one segment of a segmented export.
// Like numbered pages of one ledger copied a few at a time, each segment
// names its export, its place in it, the event it continues after, how
// many events came before that point (recounted when it was read), and
// the SHA-256 of the previous segment's signed payload, so a verifier can
// tell a dropped, reordered or replaced segment, and the last one says the
// export is complete.
type AuditSegment struct {
	Format     string             `json:"format"`
	ID         string             `json:"id"`
	ExportID   string             `json:"export_id"`
	Sequence   int                `json:"sequence"`
	Tenant     string             `json:"tenant_id"`
	Partner    string             `json:"partner_id"`
	At         time.Time          `json:"snapshot_at"`
	After      *store.EventCursor `json:"after"`
	PriorCount int64              `json:"prior_event_count"`
	Previous   string             `json:"previous_segment_sha256"`
	EventCount int                `json:"event_count"`
	Events     []store.Event      `json:"events"`
	Last       *store.EventCursor `json:"last"`
	Complete   bool               `json:"complete"`
	Boundary   string             `json:"protection_boundary"`
}

// SegmentRequest continues a segmented export: the first segment has no
// cursor, no prior count and no previous digest; each later one names the
// previous segment's last event, the number of events all earlier segments
// held, and the previous segment's payload SHA-256.
type SegmentRequest struct {
	ExportID   string
	Sequence   int
	After      *store.EventCursor
	PriorCount int64
	Previous   string
}

// SegmentResult is one prepared segment and what the next one needs.
type SegmentResult struct {
	Envelope      *secure.SignedAudit
	PayloadSHA256 string
	EventCount    int
	Last          *store.EventCursor
	Complete      bool
}

// ErrLateEvent: an event committed into a range an earlier segment already
// read (its transaction started before that read and finished after). The
// export cannot be completed without it, so it stops; a new export reads
// it in order.
var ErrLateEvent = fmt.Errorf("an event was recorded into a range an earlier segment already exported; start a new segmented export: %w", store.ErrConflict)

// ErrSegmentInput: the request does not continue an export the way the
// previous segment said it could (a first segment with a past, a later one
// without one, or a malformed digest or count).
var ErrSegmentInput = errors.New("malformed audit segment request")

var segmentDigest = regexp.MustCompile(`^[0-9a-f]{64}$`)

// ExportSegment reads, signs and records one segment. The read and its
// recount of earlier events share one repeatable-read view; a recount that
// differs from what earlier segments held refuses the segment
// (ErrLateEvent). Authority is rechecked live before the segment is
// released, and AuditSegmentPrepared binds the segment's payload digest,
// as AuditSnapshotPrepared does for a whole snapshot.
func (s *Service) ExportSegment(ctx context.Context, scope store.Scope, r SegmentRequest) (*SegmentResult, error) {
	first := r.Sequence == 1
	if !store.ValidID(r.ExportID) || r.Sequence < 1 || r.PriorCount < 0 ||
		first != (r.After == nil) || (first && (r.PriorCount != 0 || r.Previous != "")) || (!first && !segmentDigest.MatchString(r.Previous)) ||
		(r.After != nil && (!store.ValidID(r.After.ID) || r.After.At.IsZero())) {
		return nil, ErrSegmentInput
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	maxEvents, maxBytes := s.MaxEvents, s.MaxBytes
	if maxEvents == 0 {
		maxEvents = 10000
	}
	if maxBytes == 0 {
		maxBytes = 8 << 20
	}
	if s.KeyFile == "" {
		return nil, ErrUnconfigured
	}
	read, err := s.DB.SnapshotEventsAfter(ctx, scope, r.After, maxEvents, maxBytes)
	if err != nil {
		return nil, err
	}
	if read.PriorCount != r.PriorCount {
		return nil, ErrLateEvent
	}
	segment := AuditSegment{Format: secure.AuditSegmentFormat, ID: secure.NewID(), ExportID: r.ExportID, Sequence: r.Sequence, Tenant: scope.Tenant, Partner: scope.Partner,
		At: read.At, After: r.After, PriorCount: read.PriorCount, Previous: r.Previous, EventCount: len(read.Events), Events: read.Events, Complete: !read.More,
		Boundary: "Each segment is a signed snapshot of its own range. Together, verified in order, they hold every event recorded before the last segment was read. The signatures detect changes after export; they do not prove the database was unmodified before it."}
	if n := len(read.Events); n > 0 {
		segment.Last = &store.EventCursor{At: read.Events[n-1].At, ID: read.Events[n-1].ID}
	} else {
		segment.Last = r.After
	}
	var payload bytes.Buffer
	encoder := json.NewEncoder(&payload)
	encoder.SetEscapeHTML(false)
	if err = encoder.Encode(segment); err != nil {
		return nil, err
	}
	if payload.Len() > maxBytes {
		return nil, store.ErrLimit
	}
	envelope, err := secure.SignAuditPayloadFormat(s.KeyFile, payload.Bytes(), secure.AuditSegmentFormat)
	if err != nil {
		return nil, err
	}
	digest := secure.Digest(payload.Bytes())
	t, err := s.DB.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	if err = t.Require("audit_read"); err != nil {
		return nil, err
	}
	if _, err = t.Append(ctx, "AuditSegmentPrepared", segment.ID, map[string]any{"export_id": r.ExportID, "sequence": r.Sequence, "event_count": segment.EventCount,
		"complete": segment.Complete, "snapshot_at": read.At, "payload_sha256": digest, "key_sha256_der": envelope.KeyFingerprint}); err != nil {
		return nil, err
	}
	if err = t.Reauthorize(ctx); err != nil {
		return nil, err
	}
	if err = t.Require("audit_read"); err != nil {
		return nil, err
	}
	if err = t.Tx.Commit(ctx); err != nil {
		return nil, err
	}
	return &SegmentResult{Envelope: envelope, PayloadSHA256: digest, EventCount: segment.EventCount, Last: segment.Last, Complete: segment.Complete}, nil
}

// ExportActivityReport freezes the exact selected metadata and totals into one
// signed artifact. The event recording this export is written only after a
// fresh permission check, and is outside the frozen PostgreSQL view.
func (s *Service) ExportActivityReport(ctx context.Context, scope store.Scope, request store.ActivityReportRequest) (*secure.SignedAudit, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	maxEvents, maxBytes := s.MaxEvents, s.MaxBytes
	if maxEvents == 0 {
		maxEvents = 10000
	}
	if maxBytes == 0 {
		maxBytes = 8 << 20
	}
	snapshot, err := s.DB.SnapshotActivityReport(ctx, scope, request, maxEvents, maxBytes)
	if err != nil {
		return nil, err
	}
	if s.KeyFile == "" {
		return nil, ErrUnconfigured
	}
	var payload bytes.Buffer
	encoder := json.NewEncoder(&payload)
	encoder.SetEscapeHTML(false)
	if err = encoder.Encode(snapshot); err != nil {
		return nil, err
	}
	if payload.Len() > maxBytes {
		return nil, store.ErrLimit
	}
	sign := secure.SignAuditPayloadFormat
	if s.signReport != nil {
		sign = s.signReport
	}
	envelope, err := sign(s.KeyFile, payload.Bytes(), secure.ActivityReportFormat)
	if err != nil {
		return nil, err
	}
	t, err := s.DB.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	if err = t.Require("audit_read"); err != nil {
		return nil, err
	}
	if t.Root != "/" {
		return nil, store.ErrForbidden
	}
	_, err = t.Append(ctx, "ActivityReportSnapshotPrepared", snapshot.ID, map[string]any{
		"event_count": snapshot.Report.Total, "snapshot_at": snapshot.Report.ObservedAt,
		"payload_sha256": secure.Digest(payload.Bytes()), "key_sha256_der": envelope.KeyFingerprint,
	})
	if err != nil {
		return nil, err
	}
	if err = t.Reauthorize(ctx); err != nil {
		return nil, err
	}
	if err = t.Require("audit_read"); err != nil {
		return nil, err
	}
	if t.Root != "/" {
		return nil, store.ErrForbidden
	}
	if err = t.Tx.Commit(ctx); err != nil {
		return nil, err
	}
	return envelope, nil
}

// RunClaimedActivityReport freezes a saved definition at its leased due time.
// Only the result transaction may convert that claim into a durable success.
func (s *Service) RunClaimedActivityReport(ctx context.Context, scope store.Scope, claim store.ActivityReportScheduleClaim) (*store.ActivityReportScheduleResult, error) {
	if s == nil || s.DB == nil || claim.LeaseOwner == "" || claim.Missed != 0 {
		return nil, store.ErrExchangeInput
	}
	definition, err := s.DB.ActivityReportDefinition(ctx, scope, claim.DefinitionID)
	if err != nil {
		return nil, err
	}
	if definition.Hash != claim.DefinitionHash {
		return nil, store.ErrRevision
	}
	request, err := definition.ActivityReportDefinitionInput.At(claim.Due)
	if err != nil {
		return nil, err
	}
	envelope, err := s.ExportActivityReport(ctx, scope, request)
	if err != nil {
		return nil, err
	}
	return s.DB.CompleteActivityReportSchedule(ctx, scope, claim, envelope)
}

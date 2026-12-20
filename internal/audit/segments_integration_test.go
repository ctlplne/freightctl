//go:build integration

package audit

import (
	"encoding/json"
	"errors"
	"testing"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
)

// record commits n ordinary events, one transaction each.
func (f *auditFixture) record(t *testing.T, scope store.Scope, n int) {
	t.Helper()
	for i := 0; i < n; i++ {
		tx, err := f.db.Begin(f.ctx, scope)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = tx.Append(f.ctx, "SegmentTestRecorded", secure.NewID(), map[string]int{"n": i}); err != nil {
			tx.Tx.Rollback(f.ctx)
			t.Fatal(err)
		}
		if err = tx.Tx.Commit(f.ctx); err != nil {
			t.Fatal(err)
		}
	}
}

// TestSegmentedAuditExportChainsEveryEventInOrder exports 25 events ten at
// a time. Each segment verifies on its own (Ed25519 over its exact bytes),
// continues after the previous segment's last event, names its payload
// digest and recounts the events before it; the segments hold every event
// once, in recorded order, including the preparation events earlier
// segments wrote; only the last says complete. Another tenant's events are
// in none of them. A request whose running count is wrong is refused, and
// a malformed request is refused before reading.
func TestSegmentedAuditExportChainsEveryEventInOrder(t *testing.T) {
	f := fixture(t)
	f.record(t, f.scope, 24)
	f.record(t, f.other, 3)
	service := &Service{DB: f.db, KeyFile: f.key, MaxEvents: 10}
	exportID := secure.NewID()
	request := SegmentRequest{ExportID: exportID, Sequence: 1}
	var segments []AuditSegment
	total := int64(0)
	seen := map[string]bool{}
	for {
		result, err := service.ExportSegment(f.ctx, f.scope, request)
		if err != nil {
			t.Fatal(request.Sequence, err)
		}
		if err = secure.VerifySignedAudit(result.Envelope, secure.AuditSegmentFormat); err != nil || result.PayloadSHA256 != secure.Digest(result.Envelope.Payload) {
			t.Fatal("segment signature", err)
		}
		var s AuditSegment
		if err = json.Unmarshal(result.Envelope.Payload, &s); err != nil {
			t.Fatal(err)
		}
		if s.ExportID != exportID || s.Sequence != request.Sequence || s.Tenant != f.scope.Tenant || s.Partner != f.scope.Partner || s.PriorCount != total ||
			s.Previous != request.Previous || s.EventCount != len(s.Events) || s.Complete != result.Complete {
			t.Fatalf("segment %d header %+v", request.Sequence, s)
		}
		for i, e := range s.Events {
			if seen[e.ID] {
				t.Fatal("an event appears twice", e.ID)
			}
			seen[e.ID] = true
			previous := request.After
			if i > 0 {
				previous = &store.EventCursor{At: s.Events[i-1].At, ID: s.Events[i-1].ID}
			}
			if previous != nil && (e.At.Before(previous.At) || (e.At.Equal(previous.At) && e.ID <= previous.ID)) {
				t.Fatal("events out of recorded order")
			}
		}
		segments = append(segments, s)
		total += int64(s.EventCount)
		if result.Complete {
			break
		}
		if s.EventCount != 10 {
			t.Fatalf("a segment before the last held %d events", s.EventCount)
		}
		request = SegmentRequest{ExportID: exportID, Sequence: request.Sequence + 1, After: result.Last, PriorCount: total, Previous: result.PayloadSHA256}
	}
	// 25 recorded events and the two preparation events written after the
	// first and second segments, which the later segments hold.
	if len(segments) != 3 || total != 27 {
		t.Fatalf("%d segments holding %d events", len(segments), total)
	}
	events, err := f.db.Events(f.ctx, f.scope)
	if err != nil {
		t.Fatal(err)
	}
	prepared := 0
	for _, e := range events {
		if e.Kind == "AuditSegmentPrepared" {
			prepared++
		}
	}
	if prepared != 3 {
		t.Fatalf("%d segment preparation events, want 3", prepared)
	}
	foreign, err := f.db.Events(f.ctx, f.other)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range foreign {
		if seen[e.ID] {
			t.Fatal("another tenant's event is in the export")
		}
	}
	// A running count that disagrees with the recount is refused.
	last := segments[0].Last
	if _, err = service.ExportSegment(f.ctx, f.scope, SegmentRequest{ExportID: exportID, Sequence: 2, After: last, PriorCount: 9, Previous: secure.Digest([]byte("x"))}); !errors.Is(err, ErrLateEvent) {
		t.Fatal("a wrong running count", err)
	}
	for name, bad := range map[string]SegmentRequest{
		"no export":                    {Sequence: 1},
		"a first segment with a past":  {ExportID: exportID, Sequence: 1, After: last},
		"a later segment with no past": {ExportID: exportID, Sequence: 2, PriorCount: 10, Previous: secure.Digest([]byte("x"))},
		"a malformed previous digest":  {ExportID: exportID, Sequence: 2, After: last, PriorCount: 10, Previous: "x"},
	} {
		if _, err = service.ExportSegment(f.ctx, f.scope, bad); !errors.Is(err, ErrSegmentInput) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// TestSegmentedAuditExportRefusesAnEventCommittedLate holds a transaction
// open after it recorded an event, while the first segment is read past
// that event's recorded time; once it commits, its event sits in a range
// already exported, and the next segment's recount sees it: the export is
// refused (ErrLateEvent, a conflict) instead of silently missing it.
func TestSegmentedAuditExportRefusesAnEventCommittedLate(t *testing.T) {
	f := fixture(t)
	late, err := f.db.Begin(f.ctx, f.scope)
	if err != nil {
		t.Fatal(err)
	}
	defer late.Tx.Rollback(f.ctx)
	if _, err = late.Append(f.ctx, "SegmentTestLate", secure.NewID(), map[string]bool{"late": true}); err != nil {
		t.Fatal(err)
	}
	f.record(t, f.scope, 12)
	service := &Service{DB: f.db, KeyFile: f.key, MaxEvents: 10}
	exportID := secure.NewID()
	first, err := service.ExportSegment(f.ctx, f.scope, SegmentRequest{ExportID: exportID, Sequence: 1})
	if err != nil || first.Complete || first.EventCount != 10 {
		t.Fatalf("first segment %+v %v", first, err)
	}
	if err = late.Tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	_, err = service.ExportSegment(f.ctx, f.scope, SegmentRequest{ExportID: exportID, Sequence: 2, After: first.Last, PriorCount: 10, Previous: first.PayloadSHA256})
	if !errors.Is(err, ErrLateEvent) || !errors.Is(err, store.ErrConflict) {
		t.Fatal("an event committed late into an exported range was not detected", err)
	}
	// A new export from the start reads it in order and completes.
	request := SegmentRequest{ExportID: secure.NewID(), Sequence: 1}
	found := false
	for {
		result, err := service.ExportSegment(f.ctx, f.scope, request)
		if err != nil {
			t.Fatal(err)
		}
		var s AuditSegment
		if err = json.Unmarshal(result.Envelope.Payload, &s); err != nil {
			t.Fatal(err)
		}
		for _, e := range s.Events {
			found = found || e.Kind == "SegmentTestLate"
		}
		if result.Complete {
			break
		}
		request = SegmentRequest{ExportID: request.ExportID, Sequence: request.Sequence + 1, After: result.Last, PriorCount: request.PriorCount + int64(result.EventCount), Previous: result.PayloadSHA256}
	}
	if !found {
		t.Fatal("the new export does not hold the late event")
	}
}

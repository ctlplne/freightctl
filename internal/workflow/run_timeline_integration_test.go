//go:build integration

package workflow

import (
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/calendar"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
)

// TestRunTimelineFromExpectedArrivalToOutcome: a scheduled delivery to a
// stock SFTP receiver, worked to success, reads back as one timeline in
// time order: when the file was expected, its acceptance, the run's states,
// the step's binding and every delivery state, and the outcome its status
// observed. Another account cannot read it.
func TestRunTimelineFromExpectedArrivalToOutcome(t *testing.T) {
	f := setup(t)
	f.s.Custody.NamespaceMaxEntries = 1000
	r := newStockSFTPPeer(t, f, false)
	if _, e := f.s.Custody.PathCommand(f.ctx, f.scope, "source-dir", store.PathCommand{Operation: "mkdir", Path: "/incoming"}); e != nil {
		t.Fatal(e)
	}
	if _, e := f.s.Custody.PathCommand(f.ctx, f.scope, "publish-source", store.PathCommand{Operation: "publish", Path: "/incoming/settlement.csv", FileID: f.file.ID}); e != nil {
		t.Fatal(e)
	}
	w := f.approved(t, Definition{Schema: 1, Name: "nightly settlement", Steps: []Step{{ID: "send", Kind: "sftp.deliver",
		Connection: Reference{ID: r.connection.ID, Version: r.connection.Version, Hash: r.connection.Hash}, Filename: "settlement.csv"}}})
	due := time.Now().UTC().Truncate(time.Second).Add(3 * time.Second)
	schedule := saveSchedule(t, f, ScheduleSelection{Name: "Nightly settlement", Workflow: Reference{ID: w.ID, Version: w.Version, Hash: w.Hash},
		Source:   ScheduleSourceSelection{Directory: "/incoming", Pattern: "*.csv"},
		Calendar: calendar.Selection{Zone: "UTC", Start: due, End: due.Add(time.Minute), Times: []string{due.Format("15:04:05")}, Weekdays: []int{0, 1, 2, 3, 4, 5, 6}, Holidays: []string{}, Gap: "skip", Fold: "both"},
		Missed:   "all", CatchUp: 4, MaxActive: 4, MaxFiles: 2, Deadline: 600, Grace: 1, ExpectedAuthority: 1}, "", 0, "timeline")
	waitSchedule(t, f, due)
	_, tick := tickSchedule(t, f, schedule, "timeline-tick")
	if len(tick.RunIDs) != 1 {
		t.Fatalf("tick queued %d runs", len(tick.RunIDs))
	}
	run := tick.RunIDs[0]
	if res, e := f.s.Work(f.ctx, f.scope, run, "timeline-work"); e != nil || res.Status == nil || res.Status.Run.State != "succeeded" {
		t.Fatal("the scheduled delivery", e, res)
	}

	view, e := f.s.RunTimeline(f.ctx, f.scope, run)
	if e != nil {
		t.Fatal(e)
	}
	if view.Expected == nil || !view.Expected.DueAt.Equal(due) || !view.Expected.DeadlineAt.Equal(due.Add(600*time.Second)) || view.Expected.ScheduleID != schedule.ID {
		t.Fatalf("expected arrival %+v", view.Expected)
	}
	if view.Outcome.State != "succeeded" || view.Outcome.Reason != "all_integrity_receipts_observed" || view.Truncated {
		t.Fatalf("outcome %+v truncated %v", view.Outcome, view.Truncated)
	}
	seen := map[string]bool{}
	var deliveries, reasons []string
	for i, entry := range view.Entries {
		if i > 0 && entry.At.Before(view.Entries[i-1].At) {
			t.Fatalf("entry %d is out of time order", i)
		}
		if entry.At.Location() != time.UTC {
			t.Fatalf("entry %d is not in UTC", i)
		}
		seen[entry.Event+"/"+entry.Subject+"/"+entry.State] = true
		if entry.Event == "delivery" && entry.Subject == "step 1" {
			deliveries = append(deliveries, entry.State)
			reasons = append(reasons, entry.Reason)
		}
	}
	for _, want := range []string{"accepted/source/", "run/run/queued", "run/run/succeeded", "step_bound/step 1/", "delivery/step 1/succeeded"} {
		if !seen[want] {
			t.Fatalf("the timeline lacks %s: %+v", want, view.Entries)
		}
	}
	// Each delivery moment says why, by its observation's closed code: the
	// success is the receiver's observed integrity.
	if len(deliveries) < 3 || deliveries[len(deliveries)-1] != "succeeded" || reasons[len(reasons)-1] != "remote_file_integrity_observed" {
		t.Fatalf("delivery states %v, reasons %v", deliveries, reasons)
	}

	// Another account of the partner, without workflow permissions, cannot
	// read the run's timeline.
	tokenPath := filepath.Join(t.TempDir(), "reader")
	if e = secure.WriteToken(tokenPath); e != nil {
		t.Fatal(e)
	}
	if e = store.ProvisionPolicy(f.ctx, f.adminPath, f.scope.Tenant, f.scope.Partner, tokenPath, []string{"read", "list"}, "/"); e != nil {
		t.Fatal(e)
	}
	secret, e := secure.ReadSecret(tokenPath, 64)
	if e != nil {
		t.Fatal(e)
	}
	reader := store.Scope{Tenant: f.scope.Tenant, Partner: f.scope.Partner, TokenHash: secure.Digest(secret.Bytes)}
	secret.Close()
	if _, e = f.s.RunTimeline(f.ctx, reader, run); !errors.Is(e, store.ErrForbidden) {
		t.Fatal("an account without workflow permissions read the timeline", e)
	}
	if _, e = f.s.RunTimeline(f.ctx, f.scope, secure.NewID()); !errors.Is(e, store.ErrNotFound) {
		t.Fatal("an unknown run", e)
	}
	t.Logf("a scheduled stock-SFTP delivery read back as %d timeline entries from its expected arrival to %s (%s); delivery states %v, reasons %v",
		len(view.Entries), view.Outcome.State, view.Outcome.Reason, deliveries, reasons)
}

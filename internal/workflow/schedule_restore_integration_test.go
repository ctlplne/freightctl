//go:build integration && (linux || darwin)

package workflow

import (
	"encoding/json"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/calendar"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/delivery"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/jackc/pgx/v5"
)

// TestScheduledDeliveryRestoredFromBackupDoesNotSendASecondCopy is the
// disaster-recovery case of GOAL section 17: "restore into a clean
// environment ... and prove that schedules resume without duplicate external
// effects". A backup is taken (stock pg_dump and a custody copy) while the
// schedule is active and its file published, before the occurrence is due.
// The occurrence then runs and a stock OpenSSH receiver gets the file. The
// backup is restored into a clean database with the custody copy, so the
// restored records do not know the file was sent; the schedule is due again
// and runs again. The receiver must still hold exactly one copy.
func TestScheduledDeliveryRestoredFromBackupDoesNotSendASecondCopy(t *testing.T) {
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
	due := time.Now().UTC().Truncate(time.Second).Add(8 * time.Second)
	schedule := saveSchedule(t, f, ScheduleSelection{Name: "Nightly settlement", Workflow: Reference{ID: w.ID, Version: w.Version, Hash: w.Hash},
		Source:   ScheduleSourceSelection{Directory: "/incoming", Pattern: "*.csv"},
		Calendar: calendar.Selection{Zone: "UTC", Start: due, End: due.Add(time.Minute), Times: []string{due.Format("15:04:05")}, Weekdays: []int{0, 1, 2, 3, 4, 5, 6}, Holidays: []string{}, Gap: "skip", Fold: "both"},
		Missed:   "all", CatchUp: 4, MaxActive: 4, MaxFiles: 2, Deadline: 600, Grace: 1, ExpectedAuthority: 1}, "", 0, "nightly")

	// The backup: the schedule is active and the file published, but the
	// occurrence has not run. Stock pg_dump, and a copy of the custody
	// directory taken while nothing writes to it.
	var name string
	if e := f.admin.QueryRow(f.ctx, `SELECT current_database()`).Scan(&name); e != nil {
		t.Fatal(e)
	}
	dump := filepath.Join(t.TempDir(), "backup.dump")
	out, e := os.OpenFile(dump, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if e != nil {
		t.Fatal(e)
	}
	cmd := exec.CommandContext(f.ctx, "docker", "exec", "freightctl-postgres-v1", "pg_dump", "-U", "postgres", "-Fc", "-d", name)
	cmd.Stdout = out
	if e = cmd.Run(); e != nil {
		t.Fatal("pg_dump", e)
	}
	out.Close()
	// Stock cp -Rp keeps each file's mode, as the custody store's read-only
	// identity marker requires.
	custodyCopy := filepath.Join(t.TempDir(), "custody")
	if output, e := exec.CommandContext(f.ctx, "cp", "-Rp", f.storagePath, custodyCopy).CombinedOutput(); e != nil {
		t.Fatalf("cp: %v %.200s", e, output)
	}
	var early bool
	if e = f.admin.QueryRow(f.ctx, `SELECT clock_timestamp()<$1`, due).Scan(&early); e != nil || !early {
		t.Fatal("the backup must finish before the occurrence is due", e)
	}

	// The occurrence runs and the receiver gets the file.
	waitSchedule(t, f, due)
	_, tick := tickSchedule(t, f, schedule, "tick-before-loss")
	if len(tick.RunIDs) != 1 {
		t.Fatalf("first tick queued %d runs", len(tick.RunIDs))
	}
	first := tick.RunIDs[0]
	if res, e := f.s.Work(f.ctx, f.scope, first, "work-before-loss"); e != nil || res.Status == nil || res.Status.Run == nil || res.Status.Run.State != "succeeded" {
		t.Fatal("the scheduled delivery before the loss", e, res)
	}
	published := func() []string {
		t.Helper()
		entries, e := os.ReadDir(r.directory)
		if e != nil {
			t.Fatal(e)
		}
		names := []string{}
		for _, x := range entries {
			if !strings.HasPrefix(x.Name(), ".") {
				names = append(names, x.Name())
			}
		}
		return names
	}
	before := published()
	if len(before) != 1 {
		t.Fatalf("the receiver holds %v after one delivery", before)
	}

	// The disaster: restore the backup into a clean database with the custody
	// copy. The restored records do not know the file was sent.
	restoredName := "freightctl_restore_" + strings.ReplaceAll(secure.NewID(), "-", "")
	if _, e = f.admin.Exec(f.ctx, "CREATE DATABASE "+pgx.Identifier{restoredName}.Sanitize()); e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() {
		if _, e := f.admin.Exec(f.ctx, "DROP DATABASE "+pgx.Identifier{restoredName}.Sanitize()+" WITH (FORCE)"); e != nil {
			t.Error(e)
		}
	})
	in, e := os.Open(dump)
	if e != nil {
		t.Fatal(e)
	}
	restore := exec.CommandContext(f.ctx, "docker", "exec", "-i", "freightctl-postgres-v1", "pg_restore", "-U", "postgres", "--single-transaction", "--exit-on-error", "-d", restoredName)
	restore.Stdin = in
	if output, e := restore.CombinedOutput(); e != nil {
		t.Fatalf("pg_restore: %v %.400s", e, output)
	}
	in.Close()
	runtime, e := secure.ReadSecret(f.runtimePath, 4096)
	if e != nil {
		t.Fatal(e)
	}
	u, e := url.Parse(string(runtime.Bytes))
	runtime.Close()
	if e != nil {
		t.Fatal(e)
	}
	u.Path = "/" + restoredName
	restoredRef := filepath.Join(t.TempDir(), "restored.dsn")
	if e = os.WriteFile(restoredRef, []byte(u.String()), 0o600); e != nil {
		t.Fatal(e)
	}
	// The documented step after any restore, before anything starts: the
	// backup listed nothing in flight, so restore-hold holds nothing, takes
	// back the temporary-table privilege a restored database grants every
	// role, and acknowledges the restored database (migration 179).
	adminSecret, e := secure.ReadSecret(f.adminPath, 4096)
	if e != nil {
		t.Fatal(e)
	}
	adminURL, e := url.Parse(string(adminSecret.Bytes))
	adminSecret.Close()
	if e != nil {
		t.Fatal(e)
	}
	adminURL.Path = "/" + restoredName
	restoredAdmin := filepath.Join(t.TempDir(), "restored-admin.dsn")
	if e = os.WriteFile(restoredAdmin, []byte(adminURL.String()), 0o600); e != nil {
		t.Fatal(e)
	}
	if held, e := store.HoldAfterRestore(f.ctx, restoredAdmin); e != nil || held.Held != 0 || !held.Restored {
		t.Fatalf("restore-hold on the restored database: %+v %v", held, e)
	}
	db, e := store.Open(f.ctx, restoredRef)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(db.Pool.Close)
	disk, e := custody.Open(custodyCopy)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { disk.Close() })
	g := &Service{Custody: &custody.Service{DB: db, Disk: disk, MaxFile: f.s.Custody.MaxFile, MaxStored: f.s.Custody.MaxStored, NamespaceMaxEntries: 1000}}

	// The restored schedule is due again and runs again.
	again, e := g.TickSchedule(f.ctx, f.scope, schedule.ID, schedule.Version, "tick-after-restore", ScheduleTickRequest{Limit: 1})
	if e != nil {
		t.Fatal(e)
	}
	var view ScheduleTickResult
	if json.Unmarshal(again.Resource, &view) != nil || len(view.RunIDs) != 1 {
		t.Fatal("the restored schedule did not queue its occurrence again", view)
	}
	res, e := g.Work(f.ctx, f.scope, view.RunIDs[0], "work-after-restore")
	after := published()
	if len(after) != 1 || after[0] != before[0] {
		t.Fatalf("restoring a backup sent the scheduled file again: the receiver holds %v (before %v); work %v %v", after, before, e, res)
	}
	if e != nil || res.Status == nil || res.Status.Run == nil || res.Status.Run.State != "succeeded" {
		t.Fatal("the restored occurrence should record the file the receiver already holds", e, res)
	}
	// The same logical run has the same identity in both databases, so its
	// one step reserved the same receiver name. The restored record says what
	// the receiver showed (reconciled, no fsync claimed for this attempt),
	// and the restored attempt staged nothing.
	if view.RunIDs[0] != first {
		t.Fatalf("the restored run %s is not the original %s", view.RunIDs[0], first)
	}
	if !strings.HasPrefix(after[0], res.Dispatch.DeliveryID+"-") {
		t.Fatalf("the receiver's copy %s is not the restored delivery %s", after[0], res.Dispatch.DeliveryID)
	}
	sender := &delivery.Service{Custody: g.Custody}
	restored, e := sender.Status(f.ctx, f.scope, res.Dispatch.DeliveryID)
	if e != nil {
		t.Fatal(e)
	}
	var receipt map[string]any
	if json.Unmarshal(restored.Observation, &receipt) != nil || restored.State != "succeeded" || receipt["code"] != "remote_file_integrity_observed" ||
		receipt["reconciled"] != true || receipt["file_fsync_acknowledged"] != false || restored.Attempts != 1 {
		t.Fatalf("restored receipt %s %s attempts %d", restored.State, restored.Observation, restored.Attempts)
	}
	// The first attempt removed its staging link after publishing, so any
	// other entry would be bytes the restored attempt staged.
	entries, e := os.ReadDir(r.directory)
	if e != nil || len(entries) != 1 {
		t.Fatalf("the receiver's folder holds %d entries, want only the one published file: %v", len(entries), e)
	}
}

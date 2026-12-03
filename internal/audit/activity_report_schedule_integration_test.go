//go:build integration

package audit

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
)

func TestScheduledActivityReportRetainsExactSignedDueResult(t *testing.T) {
	f := fixture(t)
	identity, err := f.db.Identity(f.ctx, f.scope)
	if err != nil {
		t.Fatal(err)
	}
	due := time.Now().UTC().Truncate(time.Second).Add(-2 * time.Second)
	tx, err := f.db.Begin(f.ctx, f.scope)
	if err != nil {
		t.Fatal(err)
	}
	_, err = tx.Tx.Exec(f.ctx, `INSERT INTO events(tenant_id,partner_id,event_id,actor_id,kind,resource_id,payload,happened_at) VALUES($1,$2,$3,$4,$5,$6,'{"secret":"scheduled-private"}',$7)`, f.scope.Tenant, f.scope.Partner, secure.NewID(), identity.Actor, "ScheduledReportFixture", secure.NewID(), due.Add(-10*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if err = tx.Tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	d, err := f.db.CreateActivityReportDefinition(f.ctx, f.scope, store.ActivityReportDefinitionInput{
		RequestKey: "scheduled-signed-definition", Name: "Scheduled signed", Kinds: []string{"ScheduledReportFixture", "ScheduledZero"}, WindowSeconds: 60,
	})
	if err != nil {
		t.Fatal(err)
	}
	schedule, err := f.db.CreateActivityReportSchedule(f.ctx, f.scope, store.ActivityReportScheduleInput{
		RequestKey: "scheduled-signed-plan", DefinitionID: d.ID, FirstDue: due.Format(time.RFC3339), EverySeconds: 3600, GraceSeconds: 300,
	})
	if err != nil {
		t.Fatal(err)
	}
	claim, err := f.db.ClaimActivityReportSchedule(f.ctx, f.scope, schedule.ID, secure.NewID(), 30*time.Second)
	if err != nil || !claim.Due.Equal(due) {
		t.Fatalf("claim: %+v %v", claim, err)
	}
	service := &Service{DB: f.db, KeyFile: f.key}
	request, err := d.ActivityReportDefinitionInput.At(due)
	if err != nil {
		t.Fatal(err)
	}
	prepared, err := service.ExportActivityReport(f.ctx, f.scope, request)
	if err != nil {
		t.Fatal(err)
	}
	tampered := *prepared
	tampered.Signature = append([]byte{}, prepared.Signature...)
	tampered.Signature[0] ^= 1
	if _, err = f.db.CompleteActivityReportSchedule(f.ctx, f.scope, *claim, &tampered); !errors.Is(err, store.ErrExchangeInput) {
		t.Fatalf("tampered signature advanced schedule: %v", err)
	}
	if _, err = f.db.ActivityReportScheduleResult(f.ctx, f.scope, schedule.ID, due); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("tampered result was retained: %v", err)
	}
	result, err := service.RunClaimedActivityReport(f.ctx, f.scope, *claim)
	if err != nil {
		t.Fatal(err)
	}
	if result.ScheduleID != schedule.ID || !result.Due.Equal(due) || result.ClaimFence != claim.Fence || result.Envelope.Format != secure.ActivityReportFormat {
		t.Fatalf("wrong retained run: %+v", result)
	}
	var snapshot store.ActivityReportSnapshot
	if json.Unmarshal(result.Envelope.Payload, &snapshot) != nil || snapshot.Report.Total != 1 || len(snapshot.Events) != 1 || snapshot.Report.Counts[0].Count != 1 || snapshot.Report.Counts[1].Count != 0 || bytes.Contains(result.Envelope.Payload, []byte("scheduled-private")) {
		t.Fatalf("signed run changed counts or exposed payload: %+v", snapshot.Report)
	}
	read, err := f.db.ActivityReportScheduleResult(f.ctx, f.scope, schedule.ID, due)
	if err != nil || read.ID != result.ID || !bytes.Equal(read.Envelope.Payload, result.Envelope.Payload) {
		t.Fatalf("durable read: %+v %v", read, err)
	}
	status, err := f.db.ActivityReportSchedule(f.ctx, f.scope, schedule.ID)
	if err != nil || !status.NextDue.Equal(due.Add(time.Hour)) || status.Fence != claim.Fence+1 {
		t.Fatalf("signed result did not atomically advance due and fence: %+v %v", status, err)
	}
	dir := t.TempDir()
	exportPath, selectorsPath := filepath.Join(dir, "report.json"), filepath.Join(dir, "selectors.json")
	for path, value := range map[string]any{exportPath: read.Envelope, selectorsPath: request} {
		wire, e := json.Marshal(value)
		if e != nil {
			t.Fatal(e)
		}
		if e = os.WriteFile(path, wire, 0600); e != nil {
			t.Fatal(e)
		}
	}
	proof, err := exec.CommandContext(f.ctx, "python3", "../../scripts/verify-audit.py", "--export", exportPath, "--trusted-key", f.public, "--tenant", f.scope.Tenant, "--partner", f.scope.Partner, "--report-request", selectorsPath).CombinedOutput()
	if err != nil || !bytes.Contains(proof, []byte(`"verified": true`)) {
		t.Fatalf("stock OpenSSL verification failed: %v %s", err, proof)
	}
	if _, err = service.RunClaimedActivityReport(f.ctx, f.scope, *claim); !errors.Is(err, store.ErrRevision) {
		t.Fatalf("old claim repeated a signed business result: %v", err)
	}
	tx, err = f.db.Begin(f.ctx, f.scope)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Tx.Exec(f.ctx, `UPDATE activity_report_schedule_results SET envelope_wire='{}' WHERE result_id=$1`, result.ID); err == nil {
		t.Fatal("runtime changed retained signed bytes")
	}
	_ = tx.Tx.Rollback(f.ctx)
	tx, err = f.db.Begin(f.ctx, f.scope)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Append(f.ctx, "ActivityReportScheduleCompleted", schedule.ID, map[string]any{"forged": true}); err != nil {
		t.Fatal(err)
	}
	if err = tx.Tx.Commit(f.ctx); err == nil {
		t.Fatal("unprojected completion event committed")
	}
	if _, err = f.db.ActivityReportScheduleResult(f.ctx, f.other, schedule.ID, due); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("other tenant read signed run: %v", err)
	}
}

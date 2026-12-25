//go:build integration

package workflow

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
)

// A step names its protocol and its connection. Nobody gets a workflow in which
// the two differ, or a filename that the receiver could not take.
func TestAStepHasTheKindOfItsConnection(t *testing.T) {
	f := setup(t)
	smb, s3 := registered(t, f, "smb"), registered(t, f, "s3")
	for name, d := range map[string]Definition{"S3 to an SMB server": nightly("s3", smb), "SMB to a bucket": nightly("smb", s3), "SFTP to a bucket": nightly("sftp", s3), "S3 to an SSH server": nightly("s3", f.connection)} {
		if _, err := f.s.Validate(f.ctx, f.scope, PreviewRequest{Definition: d}); !errors.Is(err, ErrInput) {
			t.Error(name, "was shown as possible:", err)
		}
		if _, err := f.s.Draft(f.ctx, f.scope, "draft-"+name, DraftRequest{Definition: d}); err == nil {
			t.Error(name, "was drafted")
		}
	}
}

// A message in JetStream has a largest size. A file above it is refused before
// there is a run, and not by the server at night.
func TestAFileTooLargeForItsStepStartsNoRun(t *testing.T) {
	f := setup(t)
	f.s.Custody.MaxFile = 9 << 20
	body := make([]byte, 8<<20+1)
	large, _, err := f.s.Custody.Accept(f.ctx, f.scope, "large", int64(len(body)), secure.Digest(body), bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	for protocol, want := range map[string]error{"nats-jetstream": store.ErrLimit, "s3": nil} {
		wf := f.approved(t, nightly(protocol, registered(t, f, protocol)))
		if _, err = f.s.Run(f.ctx, f.scope, "run-"+protocol, RunRequest{Workflow: Reference{ID: wf.ID, Version: wf.Version, Hash: wf.Hash}, FileID: large.ID}); !errors.Is(err, want) {
			t.Errorf("%s: %v, want %v", protocol, err, want)
		}
	}
}

// PostgreSQL itself says what a schedule's steps do. A schedule that shows
// anything else to its reviewer is not current, and starts nothing.
func TestAScheduleShowsWhatItsStepsDo(t *testing.T) {
	f, x, _ := scheduleFixture(t, 30, "all", true)
	wf := f.approved(t, nightly("s3", registered(t, f, "s3")))
	x.Workflow = Reference{ID: wf.ID, Version: wf.Version, Hash: wf.Hash}
	s := saveSchedule(t, f, x, "", 0, "schedule")
	current := func(change string) (is bool) {
		t.Helper()
		if err := f.admin.QueryRow(f.ctx, `SELECT freightctl_schedule_effects_current(tenant_id,partner_id,actor_id,`+change+`) FROM workflow_schedules WHERE schedule_id=$1`, s.ID).Scan(&is); err != nil {
			t.Fatal(change, err)
		}
		return is
	}
	if !current("definition") {
		t.Fatal("the schedule as it is")
	}
	for _, change := range []string{
		`jsonb_set(definition,'{effects,0,receiver,s3,bucket}','"harmless"')`, `jsonb_set(definition,'{effects,0,receiver,final_path}','"/elsewhere"')`,
		`jsonb_set(definition,'{effects,0,receiver,s3,server_name}','"s3.harmless.example"')`, `definition#-'{effects,0,receiver}'`,
		`jsonb_set(definition,'{effects,0,protocol}','"smb"')`, `jsonb_set(definition,'{effects,0,address}','"s3.harmless.example:443"')`, `definition#-'{effects,0}'`,
	} {
		if current(change) {
			t.Error("it is current with", change)
		}
	}
}

// Once a schedule or a collection is over, or a second person's consent no longer
// holds, nothing is sent any more. To look whether an uncertain file has arrived sends nothing, and settles it
// still, over whatever protocol it went.
func TestTheEndOfARunStopsSendingAndNotLooking(t *testing.T) {
	settle := func(t *testing.T, f *fixture, run, trigger, refusal string) {
		t.Helper()
		try := func(from, observation string) string {
			t.Helper()
			_, err := f.admin.Exec(f.ctx, `DO $$ DECLARE d uuid:=(SELECT delivery_id FROM workflow_steps WHERE run_id='`+run+`'); BEGIN
 ALTER TABLE delivery_intents DISABLE TRIGGER USER; UPDATE delivery_intents SET state='`+from+`' WHERE delivery_id=d;
 ALTER TABLE delivery_intents ENABLE TRIGGER `+trigger+`; -- the one that is asked here
 UPDATE delivery_intents SET state='succeeded',observation='`+observation+`' WHERE delivery_id=d; RAISE EXCEPTION 'taken'; END $$`)
			if err == nil {
				t.Fatal("the attempt was not taken back")
			}
			return err.Error()
		}
		const found, sent = `{"code":"s3_object_integrity_observed","reconciled":true}`, `{"code":"s3_object_integrity_observed","reconciled":false}`
		if said := try("ambiguous", found); !strings.Contains(said, "taken") {
			t.Error("looking is refused:", said)
		}
		for name, said := range map[string]string{"sent and not only looked at": try("ambiguous", sent), "found without having been uncertain": try("retry", found)} {
			if !strings.Contains(said, refusal) {
				t.Errorf("after the end, %s: PostgreSQL says %s", name, said)
			}
		}
	}
	t.Run("schedule", func(t *testing.T) {
		f, x, _ := scheduleFixture(t, 30, "all", true)
		wf := f.approved(t, nightly("s3", registered(t, f, "s3")))
		x.Workflow = Reference{ID: wf.ID, Version: wf.Version, Hash: wf.Hash}
		due := time.Now().UTC().Truncate(time.Second).Add(5 * time.Second)
		x.Calendar.Start, x.Calendar.End, x.Calendar.Times = due, due.Add(time.Minute), []string{due.Format("15:04:05"), due.Add(time.Second).Format("15:04:05")}
		s := saveSchedule(t, f, x, "", 0, "schedule")
		waitSchedule(t, f, due)
		_, ticked := tickSchedule(t, f, s, "tick")
		if len(ticked.RunIDs) != 1 {
			t.Fatalf("it started %+v", ticked)
		}
		if _, err := f.s.Decide(f.ctx, f.scope, wf.ID, wf.Version, "over", "revoke", Decision{Hash: wf.Hash, Revision: wf.Revision}); err != nil {
			t.Fatal(err)
		}
		settle(t, f, ticked.RunIDs[0], "outbound_a_schedule_effect_guard", "current schedule and execution deadline required")
	})
	t.Run("consent", func(t *testing.T) {
		f, _, _, _ := outboundFixture(t) // a second person has to agree, and nobody did
		wf := f.approved(t, nightly("s3", registered(t, f, "s3")))
		made, err := f.s.Run(f.ctx, f.scope, "run", RunRequest{Workflow: Reference{ID: wf.ID, Version: wf.Version, Hash: wf.Hash}, FileID: f.file.ID})
		var run store.WorkflowRun
		if err != nil || json.Unmarshal(made.Resource, &run) != nil {
			t.Fatal(err)
		}
		settle(t, f, run.ID, "outbound_dispatch_effect_guard", "current outbound dispatch approval required")
	})
	t.Run("collection", func(t *testing.T) {
		x := newLocalCollection(t)
		d := nightly("s3", registered(t, x.f, "s3"))
		d.Source = &x.source
		wf := x.f.approved(t, d)
		x.selection.Workflow = Reference{ID: wf.ID, Version: wf.Version, Hash: wf.Hash}
		job, _ := startCollection(t, x.f, x.selection, "collect")
		if _, err := x.f.s.WorkCollection(x.f.ctx, x.f.scope, job.ID, "collect-work", CollectionWorkRequest{Hash: job.Hash}); err != nil {
			t.Fatal(err)
		}
		view, err := x.f.s.CollectionStatus(x.f.ctx, x.f.scope, job.ID)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = x.f.s.RefreshCollection(x.f.ctx, x.f.scope, job.ID, "send-on", Decision{Hash: job.Hash, Revision: view.Job.Revision}); err != nil {
			t.Fatal(err)
		}
		if view, err = x.f.s.CollectionStatus(x.f.ctx, x.f.scope, job.ID); err != nil || len(view.Inputs) != 1 || view.Inputs[0].RunID == nil {
			t.Fatal("no run", err)
		}
		if _, err = x.f.s.Decide(x.f.ctx, x.f.scope, wf.ID, wf.Version, "over", "revoke", Decision{Hash: wf.Hash, Revision: wf.Revision}); err != nil {
			t.Fatal(err)
		}
		settle(t, x.f, *view.Inputs[0].RunID, "outbound_ab_collection_effect", "collection source authority or execution cutoff changed")
	})
}

// Over most protocols the question whether a file has arrived only reads. Over
// AS4, OFTP2 and PeSIT it is a second transfer, so it needs all that a transfer
// needs.
func TestAskingAgainOverSomeProtocolsIsSending(t *testing.T) {
	f := setup(t)
	for schema := 1; schema <= 15; schema++ {
		var looked bool
		if err := f.admin.QueryRow(f.ctx, `SELECT freightctl_only_looked('ambiguous','succeeded',jsonb_build_object('schema_version',$1::integer),'{"reconciled":true}')`, schema).Scan(&looked); err != nil {
			t.Fatal(err)
		}
		if sends := schema == 12 || schema == 13 || schema == 14; looked == sends {
			t.Errorf("version %d: to look is not to send: %t", schema, looked)
		}
	}
}

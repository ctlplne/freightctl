//go:build integration

package workflow

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/delivery"
	"github.com/ctlplne/freightctl/internal/store"
)

// registered is a connection that sends to a server which has no address here.
func registered(t *testing.T, f *fixture, protocol string) ConnectionView {
	t.Helper()
	r := receivers("nobody.invalid:443")[protocol]
	made, err := f.s.RegisterConnection(f.ctx, f.scope, "register-"+protocol, r)
	var view ConnectionView
	if err != nil || json.Unmarshal(made.Resource, &view) != nil {
		t.Fatal(protocol, err)
	}
	return view
}

func nightly(protocol string, c ConnectionView) Definition {
	return Definition{Schema: 1, Name: "Nightly over " + protocol, Steps: []Step{{ID: "send", Kind: protocol + ".deliver", Connection: Reference{ID: c.ID, Version: c.Version, Hash: c.Hash}, Filename: "payroll.csv"}}}
}

// A workflow sends over each protocol that a single delivery stores files with.
// Its reviewer sees the whole effect before, a second person can be asked, a
// schedule starts it, and the attempt goes the ordinary way. The server's name
// has no address, and that is what each attempt says.
func TestAWorkflowSendsOverEveryStorageProtocol(t *testing.T) {
	for _, protocol := range delivery.StepProtocols[2:] {
		t.Run(protocol, func(t *testing.T) {
			f, sender, reviewer, account := outboundFixture(t)
			c := registered(t, f, protocol)
			if c.Protocol != protocol || c.Send == nil || c.Address != "nobody.invalid:443" {
				t.Fatalf("the connection shows %+v", c)
			}
			d := nightly(protocol, c)
			preview, err := f.s.Validate(f.ctx, f.scope, PreviewRequest{Definition: d, FileID: f.file.ID})
			if err != nil || len(preview.Effects) != 1 {
				t.Fatal("preview", err)
			}
			effect := preview.Effects[0]
			if effect.Protocol != protocol || effect.Receiver == nil || effect.Receiver.Protocol != protocol || !strings.Contains(effect.Receiver.FinalPath, delivery.Upcoming) || effect.Address != c.Address || effect.User != effect.Receiver.User {
				t.Fatalf("the preview shows %+v", effect)
			}
			wf := f.approved(t, d)
			made, err := f.s.Run(f.ctx, f.scope, "run", RunRequest{Workflow: Reference{ID: wf.ID, Version: wf.Version, Hash: wf.Hash}, FileID: f.file.ID})
			var run store.WorkflowRun
			if err != nil || json.Unmarshal(made.Resource, &run) != nil {
				t.Fatal("run", err)
			}
			status, err := f.s.Status(f.ctx, f.scope, run.ID)
			if err != nil || len(status.Steps) != 1 || status.Steps[0].State != "queued" {
				t.Fatal(status, err)
			}
			intent, err := sender.Status(f.ctx, f.scope, status.Steps[0].DeliveryID)
			if err != nil {
				t.Fatal(err)
			}
			// A second person has to agree, and sees the run beside the effect.
			if _, err = f.s.Work(f.ctx, f.scope, run.ID, "alone"); !errors.Is(err, store.ErrDispatchApproval) {
				t.Fatal("it was tried without the second person", err)
			}
			_, review, _ := proposeDispatch(t, f, sender, intent, account.ID, "review")
			if _, _, err = decideDispatch(t, f, sender, reviewer, review, "approve", "consent"); err != nil {
				t.Fatal(err)
			}
			seen, err := sender.DispatchReview(f.ctx, reviewer, review.ID)
			if err != nil || seen.Definition.Effect.Workflow == nil || seen.Definition.Effect.Workflow.RunID != run.ID || seen.Definition.Effect.Protocol != protocol {
				t.Fatalf("the reviewer sees %+v %v", seen, err)
			}
			worked, err := f.s.Work(f.ctx, f.scope, run.ID, "together")
			if err != nil || worked.Status.Steps[0].State != "retry" || !strings.Contains(string(worked.Status.Steps[0].Observation), "receiver_name_unknown") {
				t.Fatal("the attempt", worked, err)
			}
		})
	}
}

// PostgreSQL works the effects of a schedule out for itself, and starts nothing
// if they are not those that somebody approved.
func TestAScheduleStartsStepsOverEveryStorageProtocol(t *testing.T) {
	for _, protocol := range delivery.StepProtocols[2:] {
		t.Run(protocol, func(t *testing.T) {
			f, x, _ := scheduleFixture(t, 30, "all", true)
			wf := f.approved(t, nightly(protocol, registered(t, f, protocol)))
			x.Workflow = Reference{ID: wf.ID, Version: wf.Version, Hash: wf.Hash}
			due := time.Now().UTC().Truncate(time.Second).Add(5 * time.Second)
			x.Calendar.Start, x.Calendar.End, x.Calendar.Times = due, due.Add(time.Minute), []string{due.Format("15:04:05"), due.Add(time.Second).Format("15:04:05")}
			s := saveSchedule(t, f, x, "", 0, "schedule")
			waitSchedule(t, f, due)
			_, ticked := tickSchedule(t, f, s, "tick")
			if len(ticked.RunIDs) != 1 {
				t.Fatalf("it started %+v", ticked)
			}
			worked, err := f.s.Work(f.ctx, f.scope, ticked.RunIDs[0], "work")
			if err != nil || worked.Status.Steps[0].State != "retry" || !strings.Contains(string(worked.Status.Steps[0].Observation), "receiver_name_unknown") {
				t.Fatal("the scheduled attempt", err)
			}
		})
	}
}

// Whoever can write rows cannot turn a run to another receiver, not even within
// the same bucket. Neither can a connection say anything about its receiver that
// a single delivery could not.
func TestPostgreSQLHoldsAStepToItsConnection(t *testing.T) {
	f := setup(t)
	c := registered(t, f, "s3")
	wf := f.approved(t, nightly("s3", c))
	made, err := f.s.Run(f.ctx, f.scope, "run", RunRequest{Workflow: Reference{ID: wf.ID, Version: wf.Version, Hash: wf.Hash}, FileID: f.file.ID})
	var run store.WorkflowRun
	if err != nil || json.Unmarshal(made.Resource, &run) != nil {
		t.Fatal(err)
	}
	forge := func(change string) string {
		t.Helper()
		_, err := f.admin.Exec(f.ctx, `DO $$ BEGIN
 ALTER TABLE delivery_intents DISABLE TRIGGER delivery_guard; -- it lets nobody change any definition
 UPDATE delivery_intents SET definition=`+change+` WHERE delivery_id=(SELECT delivery_id FROM workflow_steps WHERE run_id='`+run.ID+`');
 SET CONSTRAINTS ALL IMMEDIATE; RAISE EXCEPTION 'taken'; END $$`)
		return err.Error()
	}
	if said := forge("definition"); !strings.Contains(said, "taken") {
		t.Fatal("the delivery as it is:", said)
	}
	for name, change := range map[string]string{
		"another prefix":           `jsonb_set(definition,'{s3,prefix}','"acme/payroll"')`,
		"another bucket":           `jsonb_set(definition,'{s3,destination,bucket}','"somebody-elses"')`,
		"another server":           `jsonb_set(definition,'{s3,destination,address}','"s3.elsewhere.example:443"')`,
		"another key":              `jsonb_set(definition,'{s3,destination,secret_key_reference}','"/k/other"')`,
		"another name":             `jsonb_set(definition,'{filename}','"other.csv"')`,
		"another run":              `jsonb_set(definition,'{workflow_binding,run_id}',to_jsonb(gen_random_uuid()::text))`,
		"no binding to a real run": `jsonb_set(definition,'{workflow_binding}','{}')`,
	} {
		if said := forge(change); !strings.Contains(said, "exact workflow run") {
			t.Errorf("%s: PostgreSQL says %s", name, said)
		}
	}
	valid := func(change string) (is bool) {
		t.Helper()
		if err := f.admin.QueryRow(f.ctx, `SELECT freightctl_sending_connection(`+change+`) FROM connection_revisions WHERE connection_id=$1`, c.ID).Scan(&is); err != nil {
			t.Fatal(change, err)
		}
		return is
	}
	if !valid("definition") {
		t.Fatal("the connection itself")
	}
	for _, bad := range []string{`definition||'{"ftps":{}}'`, `definition-'send'`, `definition||'{"send":{}}'`, `definition||'{"send":[]}'`, `definition||'{"send":null}'`, `definition||'{"schema_version":7}'`, `definition||'{"directory":"/inbox"}'`,
		`jsonb_set(definition,'{send,dav}','{}')`, `jsonb_set(definition,'{send,s3,extra}','1')`, `jsonb_set(definition,'{send,s3,receiver_contract,overwrite}','"allowed"')`, `jsonb_set(definition,'{send,s3,destination,ca_reference}','"ca.pem"')`, `jsonb_set(definition,'{destination,user}','"root"')`} {
		if valid(bad) {
			t.Error("PostgreSQL takes a connection with", bad)
		}
	}
	if _, err = f.admin.Exec(f.ctx, `INSERT INTO connection_revisions SELECT (jsonb_populate_record(c,jsonb_build_object('version',2,'definition',jsonb_set(definition,'{send,s3,prefix}','"../up"')))).* FROM connection_revisions c WHERE connection_id=$1`, c.ID); err == nil {
		t.Error("PostgreSQL stored a prefix outside the bucket")
	}
}

// Files that a workflow fetches from a partner go on over each protocol, too,
// whether all of them go the same way or a program decides for each file.
func TestCollectedFilesGoOnOverEveryStorageProtocol(t *testing.T) {
	for i, protocol := range delivery.StepProtocols[2:] {
		t.Run(protocol, func(t *testing.T) {
			x := newLocalCollection(t)
			d := nightly(protocol, registered(t, x.f, protocol))
			d.Source = &x.source
			if i%2 == 1 {
				name := "one.csv"
				d.Schema, d.Program = 2, &Program{Nodes: []ProgramNode{{Kind: "if", When: &Condition{Op: "eq", Field: "source.name", Text: &name}, Then: []ProgramNode{{Kind: "deliver", Step: "send"}}, Else: []ProgramNode{{Kind: "deliver", Step: "send"}}}}}
			}
			wf := x.f.approved(t, d)
			x.selection.Workflow = Reference{ID: wf.ID, Version: wf.Version, Hash: wf.Hash}
			job, _ := startCollection(t, x.f, x.selection, "collect")
			if _, err := x.f.s.WorkCollection(x.f.ctx, x.f.scope, job.ID, "collect-work", CollectionWorkRequest{Hash: job.Hash}); err != nil {
				t.Fatal("collecting", err)
			}
			view, err := x.f.s.CollectionStatus(x.f.ctx, x.f.scope, job.ID)
			if err != nil || !view.Job.Captured || len(view.Inputs) != 1 {
				t.Fatal(view, err)
			}
			if view.Inputs[0].RunID == nil {
				if _, err = x.f.s.RefreshCollection(x.f.ctx, x.f.scope, job.ID, "send-on", Decision{Hash: job.Hash, Revision: view.Job.Revision}); err != nil {
					t.Fatal("sending on", err)
				}
				if view, err = x.f.s.CollectionStatus(x.f.ctx, x.f.scope, job.ID); err != nil || view.Inputs[0].RunID == nil {
					t.Fatal("the file started no run", err)
				}
			}
			worked, err := x.f.s.Work(x.f.ctx, x.f.scope, *view.Inputs[0].RunID, "work")
			if err != nil || worked.Status.Steps[0].State != "retry" || !strings.Contains(string(worked.Status.Steps[0].Observation), "receiver_name_unknown") {
				t.Fatal("the collected file's attempt", worked, err)
			}
		})
	}
}

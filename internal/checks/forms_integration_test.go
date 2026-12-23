//go:build integration

package checks

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/ctlplne/freightctl/internal/workflow"
	"github.com/jackc/pgx/v5/pgconn"
)

// formHarness is a workspace with a secure form in it. heldForms makes one
// that holds every new file for a CSV check, openForms one that does not.
type formHarness struct {
	*fixture
	t      *testing.T
	checks *Service
	flows  *workflow.Service
	form   *store.FormIssue
	flow   store.Configuration
	public store.Scope // what a submitter's request runs as
}

func heldForms(t *testing.T) *formHarness {
	t.Helper()
	h := openForms(t)
	if _, err := h.checks.Register(h.ctx, h.scope, "policy", PolicyRequest{Definition: testPolicy(t)}); err != nil {
		t.Fatal(err)
	}
	return h
}

func openForms(t *testing.T) *formHarness {
	t.Helper()
	f := setup(t)
	h := &formHarness{fixture: f, t: t, checks: &Service{Custody: f.wf.Custody}}
	h.flows = &workflow.Service{Custody: f.wf.Custody, Processor: h.checks}
	if _, err := f.wf.Custody.PathCommand(f.ctx, f.scope, "form-inbox", store.PathCommand{Operation: "mkdir", Path: "/forms"}); err != nil {
		t.Fatal(err)
	}
	h.flow = h.approved("Review a form's file")
	h.form, h.public = h.publish("form", h.flow)
	return h
}

// put stores a submission's bytes as a server from before migration 193
// did, and stops there, before the submission is accepted.
func (h *formHarness) put(r *store.SubmissionReceipt, text string) *store.File {
	h.t.Helper()
	s := h.seen(h.form, r.ID)
	file, _, err := h.wf.Custody.AcceptAt(h.ctx, h.public, "form-submission-"+r.ID, int64(len(text)), r.FileSHA256, strings.NewReader(text),
		custody.UploadTarget{Path: store.SubmissionPath(&store.Form{Inbox: "/forms"}, &s), RequireAbsent: true})
	if err != nil {
		h.t.Fatal(err)
	}
	return file
}

func (h *formHarness) approved(name string) store.Configuration {
	h.t.Helper()
	draft, err := h.flows.Draft(h.ctx, h.scope, secure.NewID(), workflow.DraftRequest{Definition: workflow.Definition{Schema: 2, Name: name, Steps: []workflow.Step{},
		Program: &workflow.Program{Nodes: []workflow.ProgramNode{{Kind: "keep_local", Reason: "local_review_required"}}}}})
	if err != nil {
		h.t.Fatal(err)
	}
	var w store.Configuration
	if err = json.Unmarshal(draft.Resource, &w); err != nil {
		h.t.Fatal(err)
	}
	decided, err := h.flows.Decide(h.ctx, h.scope, w.ID, w.Version, secure.NewID(), "approve", workflow.Decision{Hash: w.Hash, Revision: w.Revision})
	if err != nil {
		h.t.Fatal(err)
	}
	if err = json.Unmarshal(decided.Resource, &w); err != nil {
		h.t.Fatal(err)
	}
	return w
}

func (h *formHarness) publish(key string, w store.Configuration) (*store.FormIssue, store.Scope) {
	h.t.Helper()
	issue, err := h.wf.Custody.DB.PublishForm(h.ctx, h.scope, key, store.FormInput{Title: "Payroll files", Fields: []store.FormField{}, Inbox: "/forms", MaxBytes: 4096, Extensions: []string{".csv"},
		Workflow: store.FormWorkflow{ID: w.ID, Version: w.Version, Hash: w.Hash}, MaxSubmissions: 20, ExpiresInSeconds: 86400})
	if err != nil {
		h.t.Fatal(err)
	}
	public, err := h.wf.Custody.FormScope(h.ctx, h.scope.Tenant, h.scope.Partner, issue.Form.ID, issue.Secret)
	if err != nil {
		h.t.Fatal(err)
	}
	return issue, public
}

// receive declares a file; send brings its bytes.
func (h *formHarness) receive(form *store.FormIssue, text string) *store.SubmissionReceipt {
	h.t.Helper()
	receipt, err := h.wf.Custody.ReceiveFormSubmission(h.ctx, h.public, form.Form.ID, secure.NewID(),
		store.SubmissionInput{Answers: json.RawMessage(`{}`), FileName: "payroll.csv", FileSize: int64(len(text)), FileSHA256: secure.Digest([]byte(text))})
	if err != nil {
		h.t.Fatal(err)
	}
	return receipt
}
func (h *formHarness) send(form *store.FormIssue, id, text string) *workflow.FormSubmissionResult {
	h.t.Helper()
	done, err := h.flows.CompleteFormSubmission(h.ctx, h.public, form.Form.ID, id, int64(len(text)), strings.NewReader(text))
	if err != nil {
		h.t.Fatal("the submitter was refused although the bytes were stored", err)
	}
	return done
}

// seen is the submission as its owner sees it.
func (h *formHarness) seen(form *store.FormIssue, id string) store.Submission {
	h.t.Helper()
	_, list, err := h.wf.Custody.DB.FormSubmissions(h.ctx, h.scope, form.Form.ID, 0, 100)
	if err != nil {
		h.t.Fatal(err)
	}
	for _, s := range list {
		if s.ID == id {
			return s
		}
	}
	h.t.Fatal("the owner does not see submission", id)
	return store.Submission{}
}
func (h *formHarness) check(file, want string) {
	h.t.Helper()
	if _, err := h.checks.Run(h.ctx, h.scope, file, secure.NewID()); err != nil {
		h.t.Fatal(err)
	}
	if c := getCheck(h.t, h.checks, h.fixture, file); c.State != want {
		h.t.Fatalf("the check answered %s, want %s", c.State, want)
	}
}
func (h *formHarness) runs(file string) (n int) {
	h.t.Helper()
	if err := h.admin.QueryRow(h.ctx, `SELECT count(*) FROM workflow_runs WHERE file_id=$1`, file).Scan(&n); err != nil {
		h.t.Fatal(err)
	}
	return n
}

// TestFormSubmissionsWaitForTheirChecks: in a workspace that holds new files,
// a form's submitter gets a receipt as soon as the exact bytes are stored,
// and the form's workflow starts once, by itself, when the file is released.
func TestFormSubmissionsWaitForTheirChecks(t *testing.T) {
	h := heldForms(t)
	formID := h.form.Form.ID

	receipt := h.receive(h.form, goodCSV)
	for range 2 { // the second is a retry after a lost reply
		if done := h.send(h.form, receipt.ID, goodCSV); done.State != "accepted" || done.FileSHA256 != receipt.FileSHA256 {
			t.Fatal("a held file did not give a receipt", done)
		}
	}
	sub := h.seen(h.form, receipt.ID)
	if sub.State != "accepted" || sub.FileCheck != "held" || sub.FileID == "" {
		t.Fatal("the owner is not told that the file is held", sub)
	}
	path := "/forms/1-" + sub.ID[:8] + "-payroll.csv"
	if _, err := h.wf.Custody.StatPath(h.ctx, h.scope, path); !errors.Is(err, store.ErrNotFound) {
		t.Fatal("a held file reached the inbox", err)
	}
	if _, err := h.flows.StartFormSubmission(h.ctx, h.scope, formID, sub.ID); !errors.Is(err, store.ErrSubmissionHeld) {
		t.Fatal("the owner started a held submission", err)
	}
	h.check(sub.FileID, "passed")
	if s := h.seen(h.form, sub.ID); s.State != "accepted" || s.FileCheck != "passed" || h.runs(sub.FileID) != 0 {
		t.Fatal("a passed check alone started the workflow", s)
	}
	decision := releaseDecision(getCheck(t, h.checks, h.fixture, sub.FileID))
	for range 2 { // the second replays the same release
		if _, err := h.checks.Release(h.ctx, h.scope, sub.FileID, "release-first", decision); err != nil {
			t.Fatal(err)
		}
	}
	started := h.seen(h.form, sub.ID)
	if started.State != "started" || started.FileCheck != "" || started.RunID == "" || h.runs(sub.FileID) != 1 {
		t.Fatal("the release did not start the one promised run", started, h.runs(sub.FileID))
	}
	file, stored, err := h.wf.Custody.DownloadPath(h.ctx, h.scope, path)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(stored)
	stored.Close()
	if file.ID != sub.FileID || !bytes.Equal(got, []byte(goodCSV)) {
		t.Fatal("the released file is not the submitted one")
	}
	if done := h.send(h.form, sub.ID, goodCSV); done.State != "started" {
		t.Fatal("the submitter's receipt does not follow", done)
	}

	// A file its check refuses is never started, by anybody.
	broken := h.receive(h.form, "account,amount,day\n0001,not a number,2026-10-28\n")
	h.send(h.form, broken.ID, "account,amount,day\n0001,not a number,2026-10-28\n")
	bad := h.seen(h.form, broken.ID)
	h.check(bad.FileID, "rejected")
	if s := h.seen(h.form, broken.ID); s.State != "accepted" || s.FileCheck != "rejected" {
		t.Fatal("the owner is not told that the check refused the file", s)
	}
	if _, err = h.flows.StartFormSubmission(h.ctx, h.scope, formID, broken.ID); !errors.Is(err, store.ErrSubmissionHeld) || h.runs(bad.FileID) != 0 {
		t.Fatal("a rejected file was started", err)
	}
}

// TestFormSubmissionsSurviveCrashesAroundARelease stops between any two of
// the steps "bytes stored", "submission accepted", "file released" and
// "workflow started", and lets an ordinary retry finish. Only a server from
// before migration 193 could stop between the first two.
func TestFormSubmissionsSurviveCrashesAroundARelease(t *testing.T) {
	h := heldForms(t)
	formID := h.form.Form.ID
	release := func(file string, with func(string) error) {
		t.Helper()
		h.check(file, "passed")
		if err := with(file); err != nil {
			t.Fatal(err)
		}
	}
	whole := func(file string) error {
		_, err := h.checks.Release(h.ctx, h.scope, file, secure.NewID(), releaseDecision(getCheck(t, h.checks, h.fixture, file)))
		return err
	}
	started := func(name string, r *store.SubmissionReceipt, file string) {
		t.Helper()
		if s := h.seen(h.form, r.ID); s.State != "started" || s.FileID != file || h.runs(file) != 1 {
			t.Fatal(name, s, h.runs(file))
		}
	}

	// Stored and released before the submission was accepted: the
	// submitter's retry accepts and starts it.
	early := h.receive(h.form, goodCSV)
	file := h.put(early, goodCSV)
	release(file.ID, whole)
	if s := h.seen(h.form, early.ID); s.State != "received" {
		t.Fatal(s)
	}
	done, err := h.flows.CompleteFormSubmission(h.ctx, h.public, formID, early.ID, int64(len(goodCSV)), unread{t})
	if err != nil || done.State != "started" {
		t.Fatal("a retry after the release did not start", done, err)
	}
	started("released first", early, file.ID)

	// Released, then stopped before the start: the owner finishes it, and so
	// would a submitter's retry.
	for name, finish := range map[string]func(id string) error{
		"the owner's start": func(id string) error { _, err := h.flows.StartFormSubmission(h.ctx, h.scope, formID, id); return err },
		"a retry":           func(id string) error { h.send(h.form, id, goodCSV); return nil },
	} {
		r := h.receive(h.form, goodCSV)
		h.send(h.form, r.ID, goodCSV)
		held := h.seen(h.form, r.ID)
		release(held.FileID, func(file string) error {
			_, err := h.checks.release(h.ctx, h.scope, file, secure.NewID(), releaseDecision(getCheck(t, h.checks, h.fixture, file)))
			return err
		})
		if s := h.seen(h.form, r.ID); s.State != "accepted" || s.FileCheck != "" {
			t.Fatal(name, s)
		}
		if err := finish(r.ID); err != nil {
			t.Fatal(name, err)
		}
		started(name, r, held.FileID)
	}

	// Accepted and released at the same moment: whichever is last starts it.
	for range 4 {
		r := h.receive(h.form, goodCSV)
		file := h.put(r, goodCSV)
		h.check(file.ID, "passed")
		var both sync.WaitGroup
		var sent, let error
		both.Go(func() {
			_, sent = h.flows.CompleteFormSubmission(h.ctx, h.public, formID, r.ID, int64(len(goodCSV)), strings.NewReader(goodCSV))
		})
		both.Go(func() { let = whole(file.ID) })
		both.Wait()
		if sent != nil || let != nil {
			t.Fatal(sent, let)
		}
		started("both at once", r, file.ID)
	}
}

// TestAStrandedFormSubmissionIsFinishedByARetry: a server from before
// migration 193 could stop with the file in the inbox and its submission
// still waiting for it, and then refused every retry.
func TestAStrandedFormSubmissionIsFinishedByARetry(t *testing.T) {
	h := openForms(t)
	r := h.receive(h.form, goodCSV)
	file := h.put(r, goodCSV)
	for range 2 {
		done, err := h.flows.CompleteFormSubmission(h.ctx, h.public, h.form.Form.ID, r.ID, int64(len(goodCSV)), unread{t})
		if err != nil || done.State != "started" {
			t.Fatal("a retry did not finish the submission", done, err)
		}
	}
	if s := h.seen(h.form, r.ID); s.FileID != file.ID || h.runs(file.ID) != 1 {
		t.Fatal(s, h.runs(file.ID))
	}
}

// unread is a body nobody may ask for.
type unread struct{ t *testing.T }

func (u unread) Read([]byte) (int, error) {
	u.t.Error("bytes were asked for although they are stored or unwanted")
	return 0, io.EOF
}

// TestAFormFileIsStoredWithItsSubmissionOrNotAtAll: the file, its place and
// the submission's acceptance are one step, whether files are held or not.
func TestAFormFileIsStoredWithItsSubmissionOrNotAtAll(t *testing.T) {
	h := heldForms(t)
	large := "account,amount,day\n" + strings.Repeat("0001,1.01,2026-10-28\n", 20000) // too large to be received in memory
	open, err := h.wf.Custody.DB.PublishForm(h.ctx, h.scope, "large", store.FormInput{Title: "Large files", Fields: []store.FormField{}, Inbox: "/forms", MaxBytes: 1 << 20, Extensions: []string{".csv"},
		Workflow: store.FormWorkflow{ID: h.flow.ID, Version: h.flow.Version, Hash: h.flow.Hash}, MaxSubmissions: 20, ExpiresInSeconds: 86400})
	if err != nil {
		t.Fatal(err)
	}
	if h.public, err = h.wf.Custody.FormScope(h.ctx, h.scope.Tenant, h.scope.Partner, open.Form.ID, open.Secret); err != nil {
		t.Fatal(err)
	}
	stored := func() (n int) {
		t.Helper()
		if err := h.admin.QueryRow(h.ctx, `SELECT (SELECT count(*) FROM files)+(SELECT count(*) FROM namespace_entries WHERE kind='file')+(SELECT count(*) FROM file_checks)+(SELECT count(*) FROM idempotency)`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	before := stored()
	if _, err = h.admin.Exec(h.ctx, `CREATE FUNCTION freightctl_test_acceptance_failure() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'task-owned acceptance failure';END $$;
		CREATE TRIGGER zz_freightctl_test_acceptance_failure BEFORE UPDATE ON secure_form_submissions FOR EACH ROW EXECUTE FUNCTION freightctl_test_acceptance_failure()`); err != nil {
		t.Fatal(err)
	}
	var waiting []*store.SubmissionReceipt
	for _, text := range []string{goodCSV, large} {
		r := h.receive(open, text)
		if _, err = h.flows.CompleteFormSubmission(h.ctx, h.public, open.Form.ID, r.ID, int64(len(text)), io.MultiReader(strings.NewReader(text))); err == nil {
			t.Fatal("an acceptance that failed was answered as one that did not")
		}
		if n := stored(); n != before {
			t.Fatalf("a file of %d bytes stayed without its submission: %d records, want %d", len(text), n, before)
		}
		waiting = append(waiting, r)
	}
	if _, err = h.admin.Exec(h.ctx, `DROP TRIGGER zz_freightctl_test_acceptance_failure ON secure_form_submissions;DROP FUNCTION freightctl_test_acceptance_failure()`); err != nil {
		t.Fatal(err)
	}
	for i, text := range []string{goodCSV, large} {
		if done := h.send(open, waiting[i].ID, text); done.State != "accepted" {
			t.Fatal("the same request did not succeed afterwards", done)
		}
	}

	// Two requests for one submission at the same moment make one file.
	r := h.receive(open, large)
	var both sync.WaitGroup
	var states [2]string
	var errs [2]error
	for i := range 2 {
		both.Go(func() {
			done, err := h.flows.CompleteFormSubmission(h.ctx, h.public, open.Form.ID, r.ID, int64(len(large)), io.MultiReader(strings.NewReader(large)))
			if errs[i] = err; err == nil {
				states[i] = done.State
			}
		})
	}
	both.Wait()
	var files int
	if err = h.admin.QueryRow(h.ctx, `SELECT count(*) FROM idempotency WHERE request_key=$1`, "form-submission-"+r.ID).Scan(&files); err != nil || files != 1 || errs != [2]error{} || states != [2]string{"accepted", "accepted"} {
		t.Fatal("two requests for one submission", files, states, errs, err)
	}

	// A form that closed meanwhile neither asks for the bytes nor keeps any.
	late := h.receive(open, goodCSV)
	if _, err = h.wf.Custody.DB.CloseForm(h.ctx, h.scope, "close", open.Form.ID); err != nil {
		t.Fatal(err)
	}
	before = stored()
	if _, err = h.flows.CompleteFormSubmission(h.ctx, h.public, open.Form.ID, late.ID, int64(len(goodCSV)), unread{t}); !errors.Is(err, store.ErrFormClosed) || stored() != before {
		t.Fatal("a closed form took a file", err, stored()-before)
	}
}

// waits returns once so many of this database's sessions wait for a lock.
func (h *formHarness) waits(sessions int) {
	h.t.Helper()
	for range 400 {
		var n int
		if err := h.admin.QueryRow(h.ctx, `SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND wait_event_type='Lock'`).Scan(&n); err != nil {
			h.t.Fatal(err)
		}
		if n == sessions {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	h.t.Fatal("nobody waits for the lock")
}

// overtaken runs slow, stops it right after it read its submission, runs
// quick meanwhile, and lets slow go on.
func (h *formHarness) overtaken(slow, quick func() error) (slowErr, quickErr error) {
	h.t.Helper()
	// The first request that reads a submission waits inside that question
	// until the administrator lets go of lock 41. The answer it then gets is
	// the one from before it waited.
	if _, err := h.admin.Exec(h.ctx, `CREATE OR REPLACE FUNCTION freightctl_test_pause() RETURNS boolean LANGUAGE plpgsql VOLATILE AS $$ BEGIN
		IF current_query() LIKE 'SELECT submission_id::text%' AND pg_try_advisory_xact_lock(42) THEN PERFORM pg_advisory_xact_lock_shared(41);END IF;
		RETURN true;END $$;
		DROP POLICY IF EXISTS freightctl_test_pause ON secure_form_submissions;
		CREATE POLICY freightctl_test_pause ON secure_form_submissions AS RESTRICTIVE FOR SELECT USING (freightctl_test_pause())`); err != nil {
		h.t.Fatal(err)
	}
	tx, err := h.admin.Begin(h.ctx)
	if err != nil {
		h.t.Fatal(err)
	}
	defer tx.Rollback(h.ctx)
	if _, err = tx.Exec(h.ctx, `SELECT pg_advisory_xact_lock(41)`); err != nil {
		h.t.Fatal(err)
	}
	ended := make(chan error, 1)
	go func() { ended <- slow() }()
	h.waits(1)
	quickErr = quick()
	tx.Rollback(h.ctx)
	return <-ended, quickErr
}

// TestTheSecondOfTwoRequestsHearsOfTheFirst: somebody who clicks twice, or
// whose browser asks again, gets the answer that is true by then. When one
// request finished between two looks of the other, that one was told the
// submission had failed, although its file was stored.
func TestTheSecondOfTwoRequestsHearsOfTheFirst(t *testing.T) {
	h := openForms(t)
	for name, prepare := range map[string]func() (string, func() (string, error)){
		"the whole file": func() (string, func() (string, error)) {
			r := h.receive(h.form, goodCSV)
			return r.ID, func() (string, error) {
				done, err := h.flows.CompleteFormSubmission(h.ctx, h.public, h.form.Form.ID, r.ID, int64(len(goodCSV)), io.MultiReader(strings.NewReader(goodCSV)))
				if err != nil {
					return "", err
				}
				return done.State, nil
			}
		},
		"the file in pieces": func() (string, func() (string, error)) {
			r := h.receive(h.form, goodCSV)
			if _, err := h.piece(h.form.Form.ID, r.ID, 0, goodCSV); err != nil {
				t.Fatal(err)
			}
			return r.ID, func() (string, error) {
				done, err := h.flows.CompleteFormUpload(h.ctx, h.public, h.form.Form.ID, r.ID)
				if err != nil {
					return "", err
				}
				return done.State, nil
			}
		},
	} {
		id, send := prepare()
		var slow, quick string
		slowErr, quickErr := h.overtaken(func() (err error) { slow, err = send(); return err }, func() (err error) { quick, err = send(); return err })
		if slowErr != nil || quickErr != nil || slow != "started" || quick != "started" {
			t.Error(name, "- overtaken:", slow, slowErr, "- first:", quick, quickErr)
		}
		if s := h.seen(h.form, id); s.State != "started" || h.runs(s.FileID) != 1 {
			t.Error(name, s, h.runs(s.FileID))
		}
	}
	// Nothing was sent for this one, and that is still said.
	r := h.receive(h.form, goodCSV)
	if _, err := h.wf.Custody.CompleteSubmission(h.ctx, h.public, h.form.Form.ID, r.ID); !errors.Is(err, store.ErrRevision) {
		t.Error("a file that never came", err)
	}
	if _, err := h.wf.Custody.CompleteSubmission(h.ctx, h.public, h.form.Form.ID, "no-such"); !errors.Is(err, store.ErrSubmissionNotFound) {
		t.Error("no submission", err)
	}
}

// TestTwoRetriesFinishOneStrandedSubmission: the file is there from a server
// before migration 193, and both retries want to record it.
func TestTwoRetriesFinishOneStrandedSubmission(t *testing.T) {
	h := openForms(t)
	r := h.receive(h.form, goodCSV)
	file := h.put(r, goodCSV)
	tx, err := h.admin.Begin(h.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(h.ctx)
	if _, err = tx.Exec(h.ctx, `SELECT 1 FROM secure_form_submissions WHERE submission_id=$1 FOR UPDATE`, r.ID); err != nil {
		t.Fatal(err)
	}
	var both sync.WaitGroup
	var errs [2]error
	var states [2]string
	for i := range 2 {
		both.Go(func() {
			done, err := h.flows.CompleteFormSubmission(h.ctx, h.public, h.form.Form.ID, r.ID, int64(len(goodCSV)), unread{t})
			if errs[i] = err; err == nil {
				states[i] = done.State
			}
		})
	}
	h.waits(2)
	tx.Rollback(h.ctx)
	both.Wait()
	if errs != [2]error{} || states != [2]string{"started", "started"} || h.runs(file.ID) != 1 {
		t.Fatal(states, errs, h.runs(file.ID))
	}
}

// TestFormSubmitterIsNotRefusedForTheOwnersWorkflow: once the bytes are
// stored, a workflow that may no longer start is the owner's to see.
func TestFormSubmitterIsNotRefusedForTheOwnersWorkflow(t *testing.T) {
	h := heldForms(t)
	r := h.receive(h.form, goodCSV)
	h.send(h.form, r.ID, goodCSV)
	held := h.seen(h.form, r.ID)
	h.check(held.FileID, "passed")
	if _, err := h.flows.Decide(h.ctx, h.scope, h.flow.ID, h.flow.Version, "revoke", "revoke", workflow.Decision{Hash: h.flow.Hash, Revision: h.flow.Revision}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.checks.Release(h.ctx, h.scope, held.FileID, "release", releaseDecision(getCheck(t, h.checks, h.fixture, held.FileID))); err != nil {
		t.Fatal("a release failed because of a form's workflow", err)
	}
	if done := h.send(h.form, r.ID, goodCSV); done.State != "accepted" {
		t.Fatal(done)
	}
	if s := h.seen(h.form, r.ID); s.State != "accepted" || s.FileCheck != "" || h.runs(held.FileID) != 0 {
		t.Fatal(s)
	}
	if _, err := h.flows.StartFormSubmission(h.ctx, h.scope, h.form.Form.ID, r.ID); !errors.Is(err, store.ErrState) || errors.Is(err, store.ErrSubmissionHeld) {
		t.Fatal("the owner is not told why it cannot start", err)
	}
}

// TestPostgreSQLRefusesForgedHeldSubmissions writes acceptances and a start
// by hand, each with its exact event, beside valid controls.
func TestPostgreSQLRefusesForgedHeldSubmissions(t *testing.T) {
	h := heldForms(t)
	formID := h.form.Form.ID
	hold := func(key string, target *custody.UploadTarget) *store.File {
		t.Helper()
		size, sum, body := int64(len(goodCSV)), secure.Digest([]byte(goodCSV)), strings.NewReader(goodCSV)
		var file *store.File
		var err error
		if target == nil {
			file, _, err = h.wf.Custody.Accept(h.ctx, h.scope, key, size, sum, body)
		} else {
			file, _, err = h.wf.Custody.AcceptAt(h.ctx, h.scope, key, size, sum, body, *target)
		}
		if err != nil {
			t.Fatal(err)
		}
		return file
	}
	attempt := func(name, code string, work func(tx *store.Transaction) error) {
		t.Helper()
		tx, err := h.wf.Custody.DB.Begin(h.ctx, h.scope)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Tx.Rollback(h.ctx)
		err = work(tx)
		var pg *pgconn.PgError
		if code == "" && err != nil {
			t.Fatalf("control %s was refused: %v", name, err)
		}
		if code != "" && (!errors.As(err, &pg) || pg.Code != code) {
			t.Fatalf("%s was not refused with %s: %v", name, code, err)
		}
	}
	accept := func(id, file string, path any) func(tx *store.Transaction) error {
		return func(tx *store.Transaction) error {
			event, err := tx.Append(h.ctx, "SecureFormSubmissionAccepted", formID, map[string]any{"submission_id": id, "file_id": file, "path": path})
			if err != nil {
				return err
			}
			_, err = tx.Tx.Exec(h.ctx, `UPDATE secure_form_submissions SET state='accepted',file_id=$2,accepted_event_id=$3,accepted_at=clock_timestamp() WHERE submission_id=$1`, id, file, event)
			return err
		}
	}
	id := h.receive(h.form, goodCSV).ID
	inside, outside, nowhere := hold("inside", &custody.UploadTarget{Path: "/forms/a.csv"}), hold("outside", &custody.UploadTarget{Path: "/a.csv"}), hold("nowhere", nil)
	attempt("an acceptance of a file held for the inbox", "", accept(id, inside.ID, "/forms/a.csv"))
	attempt("an acceptance naming another place than the one reserved", "23514", accept(id, inside.ID, "/forms/b.csv"))
	attempt("an acceptance naming the inbox itself", "23514", accept(id, inside.ID, "/forms"))
	attempt("an acceptance naming no place", "23514", accept(id, inside.ID, nil))
	attempt("an acceptance of a file held for a place outside the inbox", "23514", accept(id, outside.ID, "/a.csv"))
	attempt("an acceptance of an outside file under an inside name", "23514", accept(id, outside.ID, "/forms/a.csv"))
	attempt("an acceptance of a file with no place reserved", "23514", accept(id, nowhere.ID, "/forms/a.csv"))

	// A run on a released file, whose check is then set back by the database
	// administrator: only a released file may be started.
	r := h.receive(h.form, goodCSV)
	h.send(h.form, r.ID, goodCSV)
	sub := h.seen(h.form, r.ID)
	h.check(sub.FileID, "passed")
	if _, err := h.checks.release(h.ctx, h.scope, sub.FileID, "release", releaseDecision(getCheck(t, h.checks, h.fixture, sub.FileID))); err != nil {
		t.Fatal(err)
	}
	made, err := h.flows.Run(h.ctx, h.scope, "form-run-"+sub.ID, workflow.RunRequest{Workflow: workflow.Reference{ID: h.flow.ID, Version: h.flow.Version, Hash: h.flow.Hash}, FileID: sub.FileID})
	if err != nil {
		t.Fatal(err)
	}
	var run struct {
		ID string `json:"id"`
	}
	if json.Unmarshal(made.Resource, &run) != nil {
		t.Fatal(string(made.Resource))
	}
	start := func(tx *store.Transaction) error { return tx.StartSubmission(h.ctx, formID, sub.ID, run.ID) }
	attempt("a start with a released file", "", start)
	back := func(state string) {
		t.Helper()
		tx, err := h.admin.Begin(h.ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(h.ctx)
		if _, err = tx.Exec(h.ctx, `SET LOCAL session_replication_role=replica`); err != nil {
			t.Fatal(err)
		}
		if _, err = tx.Exec(h.ctx, `UPDATE file_checks SET state=$2 WHERE file_id=$1`, sub.FileID, state); err != nil {
			t.Fatal(err)
		}
		if err = tx.Commit(h.ctx); err != nil {
			t.Fatal(err)
		}
	}
	back("passed")
	attempt("a start with a file still held", "23514", start)
	back("released")
	attempt("the same start once released", "", start)
}

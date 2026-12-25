//go:build integration

package checks

import (
	"context"
	"errors"
	"io"
	"path/filepath"
	"strings"
	"testing"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/store"
)

const badCSV = "account,amount,day\n0001,not a number,2026-10-28\n"

// colleague enrolls another account of the same workspace.
func colleague(t *testing.T, f *fixture, root string, grants ...string) store.Scope {
	t.Helper()
	token := filepath.Join(t.TempDir(), "token")
	if err := secure.WriteToken(token); err != nil {
		t.Fatal(err)
	}
	if err := store.ProvisionPolicy(f.ctx, f.adminPath, f.scope.Tenant, f.scope.Partner, token, grants, root); err != nil {
		t.Fatal(err)
	}
	secret, err := secure.ReadSecret(token, 64)
	if err != nil {
		t.Fatal(err)
	}
	defer secret.Close()
	return store.Scope{Tenant: f.scope.Tenant, Partner: f.scope.Partner, TokenHash: secure.Digest(secret.Bytes)}
}

func upload(t *testing.T, f *fixture, by store.Scope, path, text string) *store.File {
	t.Helper()
	file, _, err := f.wf.Custody.AcceptAt(f.ctx, by, secure.NewID(), int64(len(text)), secure.Digest([]byte(text)), strings.NewReader(text), custody.UploadTarget{Path: path})
	if err != nil {
		t.Fatal(err)
	}
	return file
}

func actorOf(t *testing.T, f *fixture, scope store.Scope) string {
	t.Helper()
	x, err := f.wf.Custody.DB.Begin(f.ctx, scope)
	if err != nil {
		t.Fatal(err)
	}
	defer x.Tx.Rollback(f.ctx)
	return x.Actor
}

// TestWhoManagesIntakeChecksEverybodysFiles: an account that may only upload
// gets its file through, because the account that manages intake checks and
// releases it, in the uploader's name and with its own beside it.
func TestWhoManagesIntakeChecksEverybodysFiles(t *testing.T) {
	f := setup(t)
	s, _, own := policyAndFile(t, f, goodCSV, true)
	sender := colleague(t, f, "/", "write", "list")
	file := upload(t, f, sender, "/from-sender.csv", goodCSV)
	owner, operator := actorOf(t, f, sender), actorOf(t, f, f.scope)

	// Accounts that do not manage intake for the whole workspace see nothing.
	for who, other := range map[string]store.Scope{
		"a checker":             colleague(t, f, "/", "read", "write", "check_run", "check_release"),
		"a manager in a folder": colleague(t, f, "/other", "read", "write", "intake_manage", "check_run", "check_release"),
	} {
		if _, err := s.ListAll(f.ctx, other, "", 10); !errors.Is(err, store.ErrForbidden) {
			t.Error(who, "listed all accounts' checks", err)
		}
		if _, err := s.Get(f.ctx, other, file.ID); !errors.Is(err, store.ErrNotFound) {
			t.Error(who, "saw another account's check", err)
		}
		if _, err := s.Run(f.ctx, other, file.ID, "not-mine"); !errors.Is(err, store.ErrNotFound) {
			t.Error(who, "ran another account's check", err)
		}
	}
	page, err := s.List(f.ctx, f.scope, "", 10)
	if err != nil || len(page.Checks) != 1 || page.Checks[0].FileID != own.ID || page.Checks[0].AccountID != "" {
		t.Fatal("the ordinary list is no longer the account's own", page, err)
	}
	if page, err = s.ListAll(f.ctx, f.scope, "", 10); err != nil || len(page.Checks) != 2 {
		t.Fatal("not every held file is listed", page, err)
	}
	for _, c := range page.Checks {
		if want := map[string][2]string{own.ID: {operator, "/checked.csv"}, file.ID: {owner, "/from-sender.csv"}}[c.FileID]; c.AccountID != want[0] || c.Path != want[1] {
			t.Error("listed as", c, "want", want)
		}
	}

	// One who may run checks but not release gets exactly that far.
	runner := colleague(t, f, "/", "read", "intake_manage", "check_run")
	if _, err = s.Run(f.ctx, runner, file.ID, "run"); err != nil {
		t.Fatal(err)
	}
	view, err := s.Get(f.ctx, runner, file.ID)
	if err != nil || view.Check.State != "passed" || !view.Current {
		t.Fatal("the check for another account", view, err)
	}
	if again, err := s.Run(f.ctx, runner, file.ID, "run"); err != nil || !again.Replayed {
		t.Fatal("a repeated request was not recognized", err)
	}
	// The owner's place itself gives no more than that, whoever asks for it.
	place := runner
	place.CheckOwner = owner
	x, err := f.wf.Custody.DB.Begin(f.ctx, place)
	if err != nil {
		t.Fatal(err)
	}
	if x.Actor != owner || x.Operator != actorOf(t, f, runner) || !x.Has("read") || !x.Has("check_run") || x.Has("check_release") || x.Has("intake_manage") {
		t.Error("in the owner's place", x.Actor, "for", x.Operator, "with", x.Permissions)
	}
	if err = x.Reauthorize(f.ctx); err != nil || x.Actor != owner {
		t.Error("asked again", err)
	}
	x.Tx.Rollback(f.ctx)
	place = sender
	place.CheckOwner = operator
	if _, err = f.wf.Custody.DB.Begin(f.ctx, place); !errors.Is(err, store.ErrForbidden) {
		t.Error("an account that only uploads took another's place", err)
	}
	place = runner
	place.CheckOwner = secure.NewID()
	if _, err = f.wf.Custody.DB.Begin(f.ctx, place); !errors.Is(err, store.ErrState) {
		t.Error("the place of an account that does not exist", err)
	}
	decision := releaseDecision(view.Check)
	if _, err = s.Release(f.ctx, runner, file.ID, "release", decision); !errors.Is(err, store.ErrForbidden) {
		t.Fatal("released without the right to", err)
	}
	if _, err = s.Release(f.ctx, f.scope, file.ID, "release", decision); err != nil {
		t.Fatal(err)
	}
	entry, err := f.wf.Custody.StatPath(f.ctx, f.scope, "/from-sender.csv")
	if err != nil || entry.Owner != owner {
		t.Fatal("the released file is not the sender's", entry, err)
	}
	_, body, err := f.wf.Custody.DownloadPath(f.ctx, f.scope, "/from-sender.csv")
	if err != nil {
		t.Fatal(err)
	}
	defer body.Close()
	if got, _ := io.ReadAll(body); string(got) != goodCSV {
		t.Fatal("other bytes were released")
	}

	// The record says whose file it was, and who did it.
	runnerActor := actorOf(t, f, runner)
	rows, err := f.admin.Query(f.ctx, `SELECT payload->>'state',actor_id::text,coalesce(payload->>'operated_by','') FROM events WHERE resource_id=$1 AND kind='FileCheckChanged' ORDER BY (payload->>'revision')::int`, file.ID)
	if err != nil {
		t.Fatal(err)
	}
	var got [][3]string
	for rows.Next() {
		var e [3]string
		if err = rows.Scan(&e[0], &e[1], &e[2]); err != nil {
			t.Fatal(err)
		}
		got = append(got, e)
	}
	want := [][3]string{{"held", owner, ""}, {"running", owner, runnerActor}, {"passed", owner, runnerActor}, {"released", owner, operator}}
	if rows.Err() != nil || len(got) != len(want) {
		t.Fatal("history", got, rows.Err())
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("event %d is %v, want %v", i, got[i], want[i])
		}
	}

	// The owner's place is only for checks, and only while the owner has the
	// rights the file came with.
	later := upload(t, f, sender, "/later.csv", goodCSV)
	if _, err = f.admin.Exec(f.ctx, `UPDATE credentials SET revoked_at=now() WHERE actor_id=$1`, owner); err != nil {
		t.Fatal(err)
	}
	if _, err = s.Run(f.ctx, f.scope, later.ID, "for-nobody"); !errors.Is(err, store.ErrState) {
		t.Fatal("a check ran for an account that is gone", err)
	}
}

// TestPostgreSQLKeepsChecksWithTheirOwner: seeing another account's check
// gives nobody a way to change it past the server.
func TestPostgreSQLKeepsChecksWithTheirOwner(t *testing.T) {
	f := setup(t)
	policyAndFile(t, f, goodCSV, true)
	file := upload(t, f, colleague(t, f, "/", "write", "list"), "/from-sender.csv", goodCSV)
	x, err := f.wf.Custody.DB.Begin(f.ctx, f.scope)
	if err != nil {
		t.Fatal(err)
	}
	defer x.Tx.Rollback(f.ctx)
	var seen int
	if err = x.Tx.QueryRow(f.ctx, `SELECT count(*) FROM file_checks WHERE file_id=$1`, file.ID).Scan(&seen); err != nil || seen != 1 {
		t.Fatal("a manager of intake does not see the check", seen, err)
	}
	done, err := x.Tx.Exec(f.ctx, `UPDATE file_checks SET code='mine_now' WHERE file_id=$1`, file.ID)
	if err != nil || done.RowsAffected() != 0 {
		t.Fatal("another account's check was changed", done, err)
	}
}

// TestRetentionSeesEverybodysRunningChecks: a file is not deleted while a
// check of whichever account reads it, and otherwise nothing about checks
// stands in the way.
func TestRetentionSeesEverybodysRunningChecks(t *testing.T) {
	f := setup(t)
	s, _, own := policyAndFile(t, f, goodCSV, true)
	sender := colleague(t, f, "/", "write", "list")
	theirs := upload(t, f, sender, "/from-sender.csv", goodCSV)
	inUse := func(as store.Scope, file string) string {
		t.Helper()
		x, err := f.wf.Custody.DB.Begin(f.ctx, as)
		if err != nil {
			t.Fatal(err)
		}
		defer x.Tx.Rollback(f.ctx)
		var why *string
		if err = x.Tx.QueryRow(f.ctx, `SELECT freightctl_file_in_use($1,$2,$3)`, as.Tenant, as.Partner, file).Scan(&why); err != nil {
			t.Fatal(err)
		}
		if why == nil {
			return ""
		}
		return *why
	}
	reader := colleague(t, f, "/", "read", "list")
	if why := inUse(reader, theirs.ID); why != "" {
		t.Fatal("a held file is in use:", why)
	}
	for _, file := range []*store.File{own, theirs} {
		x, _, ok := s.operate(f.ctx, f.scope, file.ID, "", store.ErrNotFound)
		if ok != (file == theirs) {
			t.Fatal("whose file is it?")
		}
		if _, _, _, _, _, err := s.start(f.ctx, x, file.ID, "start-"+file.ID); err != nil {
			t.Fatal(err)
		}
		for who, as := range map[string]store.Scope{"another account": reader, "the sender": sender, "who manages intake": f.scope} {
			if why := inUse(as, file.ID); why != "check_running" {
				t.Errorf("%s asks about a file under check: %q", who, why)
			}
		}
	}
}

// TestAWorkerChecksWhatWaits: one pass checks the held files of all
// accounts, and releases those that passed only when it was told to.
func TestAWorkerChecksWhatWaits(t *testing.T) {
	f := setup(t)
	s, _, _ := policyAndFile(t, f, goodCSV, true)
	first, second := colleague(t, f, "/", "write", "list"), colleague(t, f, "/", "write", "list")
	upload(t, f, first, "/good.csv", goodCSV)
	upload(t, f, second, "/bad.csv", badCSV)

	if _, err := (&Worker{Checks: s, Scope: first}).Once(f.ctx); !errors.Is(err, store.ErrForbidden) {
		t.Fatal("an account that only uploads worked as a checker", err)
	}
	runner := colleague(t, f, "/", "read", "intake_manage", "check_run")
	w := &Worker{Checks: s, Scope: runner}
	if done, err := w.Once(f.ctx); err != nil || *done != (WorkResult{Checked: 3, Passed: 2, Rejected: 1}) {
		t.Fatal("the first pass", done, err)
	}
	if done, err := w.Once(f.ctx); err != nil || *done != (WorkResult{}) {
		t.Fatal("a second pass found something to do", done, err)
	}
	if _, err := f.wf.Custody.StatPath(f.ctx, f.scope, "/good.csv"); !errors.Is(err, store.ErrNotFound) {
		t.Fatal("a check alone published a file", err)
	}
	if _, err := (&Worker{Checks: s, Scope: runner, Release: true}).Once(f.ctx); !errors.Is(err, store.ErrForbidden) {
		t.Fatal("a worker released without the right to", err)
	}
	releasing := &Worker{Checks: s, Scope: colleague(t, f, "/", "read", "write", "intake_manage", "check_run", "check_release"), Release: true}
	if done, err := releasing.Once(f.ctx); err != nil || *done != (WorkResult{Released: 2}) {
		t.Fatal("releasing what had passed", done, err)
	}
	upload(t, f, second, "/at-once.csv", goodCSV)
	// A file whose sender is gone waits, and holds up nobody.
	gone := colleague(t, f, "/", "write", "list")
	upload(t, f, gone, "/gone.csv", goodCSV)
	if _, err := f.admin.Exec(f.ctx, `UPDATE credentials SET revoked_at=now() WHERE actor_id=$1`, actorOf(t, f, gone)); err != nil {
		t.Fatal(err)
	}
	upload(t, f, first, "/after.csv", goodCSV)
	if done, err := releasing.Once(f.ctx); err != nil || *done != (WorkResult{Checked: 2, Passed: 2, Released: 2, Waiting: 1}) {
		t.Fatal("checking and releasing in one pass", done, err)
	}
	for _, path := range []string{"/good.csv", "/at-once.csv", "/after.csv", "/checked.csv"} {
		if _, err := f.wf.Custody.StatPath(f.ctx, f.scope, path); err != nil {
			t.Error(path, "was not published", err)
		}
	}
	for _, path := range []string{"/bad.csv", "/gone.csv"} {
		if _, err := f.wf.Custody.StatPath(f.ctx, f.scope, path); !errors.Is(err, store.ErrNotFound) {
			t.Error(path, "was published", err)
		}
	}
	ctx, cancel := context.WithCancel(f.ctx)
	cancel()
	if _, err := releasing.Once(ctx); err == nil {
		t.Fatal("a stopped worker went on")
	}
}

// TestOnlyWaitingFilesCountAgainstTheCeiling: an account whose files were
// refused, however many, can go on sending.
func TestOnlyWaitingFilesCountAgainstTheCeiling(t *testing.T) {
	f := setup(t)
	if err := store.SetWaitingChecks(3); err != nil {
		t.Fatal(err)
	}
	defer store.SetWaitingChecks(store.DefaultWaitingChecks)
	s, _, _ := policyAndFile(t, f, badCSV, false)
	sender := colleague(t, f, "/", "write", "list")
	w := &Worker{Checks: s, Scope: f.scope}
	for range 3 {
		for range 2 {
			upload(t, f, sender, "/"+secure.NewID()+".csv", badCSV)
		}
		if _, err := w.Once(f.ctx); err != nil {
			t.Fatal(err)
		}
	}
	for range 3 {
		upload(t, f, sender, "/"+secure.NewID()+".csv", goodCSV)
	}
	full := func() error {
		_, _, err := f.wf.Custody.Accept(f.ctx, sender, secure.NewID(), int64(len(goodCSV)), secure.Digest([]byte(goodCSV)), strings.NewReader(goodCSV))
		return err
	}
	if err := full(); !errors.Is(err, store.ErrLimit) {
		t.Fatal("more files wait than may", err)
	}
	if _, err := (&Worker{Checks: s, Scope: f.scope, Release: true}).Once(f.ctx); err != nil {
		t.Fatal(err)
	}
	if err := full(); err != nil {
		t.Fatal("released files still count", err)
	}
}

// TestAnOperatorsReleaseStartsTheFormsRun: the promise a form made is kept
// whoever releases the file.
func TestAnOperatorsReleaseStartsTheFormsRun(t *testing.T) {
	h := heldForms(t)
	receipt := h.receive(h.form, goodCSV)
	h.send(h.form, receipt.ID, goodCSV)
	sub := h.seen(h.form, receipt.ID)
	w := &Worker{Checks: h.checks, Scope: colleague(t, h.fixture, "/", "read", "write", "intake_manage", "check_run", "check_release"), Release: true}
	if done, err := w.Once(h.ctx); err != nil || done.Released != 1 {
		t.Fatal(done, err)
	}
	if started := h.seen(h.form, sub.ID); started.State != "started" || h.runs(sub.FileID) != 1 {
		t.Fatal("the form's run did not start", started, h.runs(sub.FileID))
	}
}

// TestAHeldSubmissionIsCheckedWhileItsOwnerIsAway: the form's owner signs in
// through an identity provider and that sign-in has run out. Under the
// partner's link rule the form takes the file, an operator's worker checks
// and releases it, and the run starts; after the rule's days it waits.
func TestAHeldSubmissionIsCheckedWhileItsOwnerIsAway(t *testing.T) {
	h := heldForms(t)
	runner := colleague(t, h.fixture, "/", "read", "write", "intake_manage", "check_run", "check_release")
	days := 2
	if _, err := h.wf.Custody.DB.SetLinkGrace(h.ctx, h.scope, store.LinkGraceCommand{GraceDays: &days}); err != nil {
		t.Fatal(err)
	}
	// By the database's superuser and without triggers: the clock itself
	// cannot be moved.
	signedIn := func(ago string) {
		t.Helper()
		tx, err := h.admin.Begin(h.ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(h.ctx)
		if _, err = tx.Exec(h.ctx, `SET LOCAL session_replication_role=replica`); err != nil {
			t.Fatal(err)
		}
		h.scope.TokenHash = secure.Digest([]byte(secure.NewID()))
		tag, err := tx.Exec(h.ctx, `UPDATE credentials SET renewable=true,token_hash=$2,signed_in_at=clock_timestamp()-$3::interval,expires_at=clock_timestamp()-$3::interval+interval '15 minutes'
			WHERE actor_id=(SELECT actor_id FROM secure_forms WHERE form_id=$1)`, h.form.Form.ID, h.scope.TokenHash, ago)
		if err != nil || tag.RowsAffected() != 1 {
			t.Fatal(tag, err)
		}
		if err = tx.Commit(h.ctx); err != nil {
			t.Fatal(err)
		}
	}
	signedIn("47 hours")
	receipt := h.receive(h.form, goodCSV)
	h.send(h.form, receipt.ID, goodCSV)
	// A worker lets a refused file rest for a while, so each look is a new one.
	once := func() (*WorkResult, error) {
		return (&Worker{Checks: h.checks, Scope: runner, Release: true}).Once(h.ctx)
	}
	signedIn("49 hours")
	if done, err := once(); err != nil || done.Released != 0 {
		t.Fatal("a file was released after the rule's days", done, err)
	}
	signedIn("47 hours")
	if done, err := once(); err != nil || done.Released != 1 {
		t.Fatal("a file under the rule", done, err)
	}
	signedIn("0 hours")
	if started := h.seen(h.form, receipt.ID); started.State != "started" || h.runs(started.FileID) != 1 {
		t.Fatal("the form's run did not start", started)
	}
}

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

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/jackc/pgx/v5/pgconn"
)

// longCSV takes three pieces: every one but the last holds at least 64 KiB.
var longCSV = "account,amount,day\n" + strings.Repeat("0001,1.01,2026-10-28\n", 9_000)

const kib = 1 << 10

// publishUpTo publishes a form that takes files of that size.
func (h *formHarness) publishUpTo(size int64) (*store.FormIssue, store.Scope) {
	h.t.Helper()
	issue, err := h.wf.Custody.DB.PublishForm(h.ctx, h.scope, secure.NewID(), store.FormInput{Title: "Large files", Fields: []store.FormField{}, Inbox: "/forms", MaxBytes: size, Extensions: []string{".csv"},
		Workflow: store.FormWorkflow{ID: h.flow.ID, Version: h.flow.Version, Hash: h.flow.Hash}, MaxSubmissions: 20, ExpiresInSeconds: 86400})
	if err != nil {
		h.t.Fatal(err)
	}
	public, err := h.wf.Custody.FormScope(h.ctx, h.scope.Tenant, h.scope.Partner, issue.Form.ID, issue.Secret)
	if err != nil {
		h.t.Fatal(err)
	}
	return issue, public
}

// piece sends one part of a submission's file, as the HTTPS server does.
func (h *formHarness) piece(form, id string, offset int, part string) (*custody.SubmissionUpload, error) {
	h.t.Helper()
	p, err := h.wf.Custody.ReceivePiece(h.ctx, h.public, int64(len(part)), strings.NewReader(part))
	if err != nil {
		h.t.Fatal(err)
	}
	return h.wf.Custody.AppendSubmission(h.ctx, h.public, form, id, int64(offset), p)
}

func (h *formHarness) tickets(id string) (open, all int) {
	h.t.Helper()
	if err := h.admin.QueryRow(h.ctx, `SELECT count(*) FILTER (WHERE state='open'),count(*) FROM upload_sessions WHERE submission_id=$1`, id).Scan(&open, &all); err != nil {
		h.t.Fatal(err)
	}
	return open, all
}

// TestAFormFileContinuesWhereItStopped: whoever has only a form link can lose
// the line at any point, ask how far the file came, and go on from there.
func TestAFormFileContinuesWhereItStopped(t *testing.T) {
	h := openForms(t)
	h.form, h.public = h.publishUpTo(1 << 20)
	form, c := h.form.Form.ID, h.wf.Custody
	receipt := h.receive(h.form, longCSV)
	at := func(want int64) {
		t.Helper()
		if p, err := c.SubmissionProgress(h.ctx, h.public, form, receipt.ID); err != nil || p.Offset != want || p.State != "received" || p.FileSize != int64(len(longCSV)) || !p.ExpiresAt.Equal(h.seen(h.form, receipt.ID).ReceivedAt.Add(store.SubmissionPatience)) {
			t.Fatalf("progress %+v %v, want offset %d", p, err, want)
		}
	}
	at(0)
	if _, err := h.piece(form, receipt.ID, 64*kib, longCSV[64*kib:]); !errors.Is(err, store.ErrRevision) {
		t.Fatal("a piece was taken that follows nothing", err)
	}
	if _, err := h.flows.CompleteFormUpload(h.ctx, h.public, form, receipt.ID); !errors.Is(err, store.ErrRevision) {
		t.Fatal("a file without pieces was completed", err)
	}
	// Two first pieces at once, as an impatient retry sends them.
	var both sync.WaitGroup
	for range 2 {
		both.Go(func() {
			if p, err := h.piece(form, receipt.ID, 0, longCSV[:70*kib]); err != nil || p.Offset != 70*kib {
				t.Error("a first piece", p, err)
			}
		})
	}
	both.Wait()
	at(70 * kib)
	if open, all := h.tickets(receipt.ID); open != 1 || all != 1 {
		t.Fatal(open, "open of", all, "tickets for one submission")
	}
	if p, err := h.piece(form, receipt.ID, 70*kib, longCSV[70*kib:140*kib]); err != nil || p.Offset != 140*kib {
		t.Fatal(p, err)
	}
	// An answer that was lost: the same piece again changes nothing.
	if p, err := h.piece(form, receipt.ID, 70*kib, longCSV[70*kib:140*kib]); err != nil || p.Offset != 140*kib {
		t.Fatal("a repeated piece", p, err)
	}
	if _, err := h.flows.CompleteFormUpload(h.ctx, h.public, form, receipt.ID); err == nil {
		t.Fatal("an unfinished file was completed")
	}
	if _, err := h.piece(form, receipt.ID, 140*kib, longCSV[140*kib:]+"more"); !errors.Is(err, store.ErrFormFile) {
		t.Fatal("more bytes than declared were taken", err)
	}
	if _, err := h.piece(form, receipt.ID, 140*kib, longCSV); !errors.Is(err, store.ErrFormFile) {
		t.Fatal("a whole file more than declared was taken", err)
	}
	if _, err := h.piece(form, receipt.ID, 140*kib, longCSV[140*kib:141*kib]); !errors.Is(err, store.ErrFormFile) {
		t.Fatal("crumbs were taken", err)
	}
	at(140 * kib)
	// The owner's own uploads are not mixed up with a stranger's.
	if page, err := c.ListUploads(h.ctx, h.scope, "", 10); err != nil || len(page.Uploads) != 0 || page.BlockedByAccessChange {
		t.Fatal("the owner's uploads list a form's ticket", page, err)
	}
	if p, err := h.piece(form, receipt.ID, 140*kib, longCSV[140*kib:]); err != nil || p.Offset != int64(len(longCSV)) {
		t.Fatal(p, err)
	}
	for range 2 { // the second is a retry after a lost reply
		done, err := h.flows.CompleteFormUpload(h.ctx, h.public, form, receipt.ID)
		if err != nil || done.State != "started" || done.FileSHA256 != receipt.FileSHA256 {
			t.Fatal(done, err)
		}
	}
	sub := h.seen(h.form, receipt.ID)
	if h.runs(sub.FileID) != 1 {
		t.Fatal(h.runs(sub.FileID), "runs for one file")
	}
	if p, err := c.SubmissionProgress(h.ctx, h.public, form, receipt.ID); err != nil || p.State != "started" || p.Offset != p.FileSize {
		t.Fatal("a finished file", p, err)
	}
	if p, err := h.piece(form, receipt.ID, 0, longCSV[:70*kib]); err != nil || p.State != "started" {
		t.Fatal("a late piece", p, err)
	}
	_, stored, err := c.Download(h.ctx, h.scope, sub.FileID)
	if err != nil {
		t.Fatal(err)
	}
	defer stored.Close()
	if got, _ := io.ReadAll(stored); !bytes.Equal(got, []byte(longCSV)) {
		t.Fatal("the pieces were put together wrongly")
	}
	// Nothing of the pieces stays behind.
	if report, err := c.Reconcile(h.ctx, h.scope); err != nil || !report.Consistent || report.Counts["verified_checkpoint"] != 0 {
		t.Fatal("storage after the file was put together", report, err)
	}
}

// TestAFormFileInPiecesMustBeTheDeclaredOne: wrong bytes never become a
// submission's file, whole or in pieces, and do not lock its sender out.
func TestAFormFileInPiecesMustBeTheDeclaredOne(t *testing.T) {
	h := openForms(t)
	form := h.form.Form.ID
	receipt := h.receive(h.form, goodCSV)
	wrong := strings.Replace(goodCSV, "1.01", "9.99", 1)
	for n := range 4 {
		if p, err := h.piece(form, receipt.ID, 0, wrong); err != nil || p.Offset != int64(len(wrong)) {
			t.Fatal(n, p, err)
		}
		if _, err := h.flows.CompleteFormUpload(h.ctx, h.public, form, receipt.ID); !errors.Is(err, store.ErrFormFile) {
			t.Fatal("other bytes than declared were accepted", err)
		}
		if p, err := h.wf.Custody.SubmissionProgress(h.ctx, h.public, form, receipt.ID); err != nil || p.Offset != 0 {
			t.Fatal("the sender cannot begin again", p, err)
		}
	}
	other, _ := h.publish("other", h.approved("Another form"))
	if _, err := h.piece(other.Form.ID, receipt.ID, 0, goodCSV); !errors.Is(err, store.ErrSubmissionNotFound) {
		t.Error("another form took this form's submission", err)
	}
	// Pieces first, then the whole file at once: the pieces go.
	if _, err := h.piece(form, receipt.ID, 0, wrong); err != nil {
		t.Fatal(err)
	}
	if done := h.send(h.form, receipt.ID, goodCSV); done.State != "started" {
		t.Fatal(done)
	}
	if open, all := h.tickets(receipt.ID); open != 0 || all != 5 {
		t.Fatal(open, "open of", all, "tickets after the whole file came")
	}
	if report, err := h.wf.Custody.Reconcile(h.ctx, h.scope); err != nil || !report.Consistent || report.Counts["verified_checkpoint"] != 0 {
		t.Fatal("pieces stayed behind", report, err)
	}
	// Five beginnings are the end.
	again := h.receive(h.form, goodCSV)
	for n := range 6 {
		_, err := h.piece(form, again.ID, 0, wrong)
		if n == 5 {
			if !errors.Is(err, store.ErrLimit) {
				t.Fatal("a sixth beginning", err)
			}
			break
		}
		if err != nil {
			t.Fatal(n, err)
		}
		if _, err = h.flows.CompleteFormUpload(h.ctx, h.public, form, again.ID); !errors.Is(err, store.ErrFormFile) {
			t.Fatal(err)
		}
	}
}

// TestAFormWaitsADayForItsFile, sent whole or in pieces, and no longer.
func TestAFormWaitsADayForItsFile(t *testing.T) {
	h := heldForms(t)
	h.form, h.public = h.publishUpTo(1 << 20)
	form := h.form.Form.ID
	earlier := func(id, by string) {
		t.Helper()
		for _, sql := range []string{`ALTER TABLE secure_form_submissions DISABLE TRIGGER USER`, `UPDATE secure_form_submissions SET received_at=received_at-interval '` + by + `' WHERE submission_id='` + id + `'`, `ALTER TABLE secure_form_submissions ENABLE TRIGGER USER`} {
			if _, err := h.admin.Exec(h.ctx, sql); err != nil {
				t.Fatal(err)
			}
		}
	}
	inPieces, whole, late := h.receive(h.form, longCSV), h.receive(h.form, goodCSV), h.receive(h.form, goodCSV)
	if _, err := h.piece(form, inPieces.ID, 0, longCSV[:70*kib]); err != nil {
		t.Fatal(err)
	}
	if _, err := h.piece(form, late.ID, 0, goodCSV); err != nil {
		t.Fatal(err)
	}
	earlier(inPieces.ID, "23 hours")
	earlier(whole.ID, "23 hours")
	earlier(late.ID, "24 hours")
	if _, err := h.piece(form, inPieces.ID, 70*kib, longCSV[70*kib:]); err != nil {
		t.Fatal(err)
	}
	if done, err := h.flows.CompleteFormUpload(h.ctx, h.public, form, inPieces.ID); err != nil || done.State != "accepted" {
		t.Fatal("a file in pieces after 23 hours", done, err)
	}
	if s := h.seen(h.form, inPieces.ID); s.FileCheck != "held" {
		t.Fatal("a file in pieces went past the checks", s)
	}
	if done := h.send(h.form, whole.ID, goodCSV); done.State != "accepted" {
		t.Fatal("a whole file after 23 hours", done)
	}
	for what, try := range map[string]func() error{
		"progress": func() error { _, err := h.wf.Custody.SubmissionProgress(h.ctx, h.public, form, late.ID); return err },
		"a piece":  func() error { _, err := h.piece(form, late.ID, 0, goodCSV); return err },
		"the end":  func() error { _, err := h.flows.CompleteFormUpload(h.ctx, h.public, form, late.ID); return err },
		"whole": func() error {
			_, err := h.flows.CompleteFormSubmission(h.ctx, h.public, form, late.ID, int64(len(goodCSV)), strings.NewReader(goodCSV))
			return err
		},
	} {
		if err := try(); !errors.Is(err, store.ErrSubmissionState) {
			t.Error(what, "after a day", err)
		}
	}
}

// TestPostgreSQLRefusesForgedFormTickets: the database itself binds a ticket
// to one waiting submission of the ticket's own account.
func TestPostgreSQLRefusesForgedFormTickets(t *testing.T) {
	h := openForms(t)
	receipt := h.receive(h.form, goodCSV)
	stranger := colleague(t, h.fixture, "/", "read", "write", "list")
	forge := func(scope store.Scope, change func(*store.UploadSession)) error {
		t.Helper()
		x, err := h.wf.Custody.DB.Begin(h.ctx, scope)
		if err != nil {
			t.Fatal(err)
		}
		defer x.Tx.Rollback(h.ctx)
		now, err := x.DatabaseTime(h.ctx)
		if err != nil {
			t.Fatal(err)
		}
		ends := now.Add(store.SubmissionPatience)
		u := &store.UploadSession{ID: secure.NewID(), StorageID: h.wf.Custody.Disk.Identity(), Actor: x.Actor, Root: x.Root, Authority: x.AuthorityRevision, Target: json.RawMessage(`{"Path":"/forms/x.csv"}`),
			ExpectedSize: int64(len(goodCSV)), ExpectedSHA: secure.Digest([]byte(goodCSV)), State: "open", Revision: 1, ExpiresAt: &ends, Submission: receipt.ID}
		change(u)
		if err = x.SaveUpload(h.ctx, nil, u, "UploadSessionCreated", nil); err != nil {
			return err
		}
		return x.Tx.Commit(h.ctx)
	}
	refused := func(what, code string, err error) {
		t.Helper()
		var pg *pgconn.PgError
		if !errors.As(err, &pg) || pg.Code != code {
			t.Error(what, err)
		}
	}
	refused("another account's submission", "23514", forge(stranger, func(*store.UploadSession) {}))
	refused("another size", "23514", forge(h.scope, func(u *store.UploadSession) { u.ExpectedSize++ }))
	refused("another file", "23514", forge(h.scope, func(u *store.UploadSession) { u.ExpectedSHA = secure.Digest([]byte("other")) }))
	refused("no such submission", "23514", forge(h.scope, func(u *store.UploadSession) { u.Submission = secure.NewID() }))
	if err := forge(h.scope, func(*store.UploadSession) {}); err != nil {
		t.Fatal("the honest ticket", err)
	}
	refused("a second open ticket", "23505", forge(h.scope, func(*store.UploadSession) {}))
	x, err := h.wf.Custody.DB.Begin(h.ctx, h.scope)
	if err != nil {
		t.Fatal(err)
	}
	defer x.Tx.Rollback(h.ctx)
	_, err = x.Tx.Exec(h.ctx, `UPDATE upload_sessions SET submission_id=NULL,revision=revision+1 WHERE submission_id=$1`, receipt.ID)
	refused("a ticket cut loose from its submission", "23514", err)
}

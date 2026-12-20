//go:build integration

package store

import (
	"errors"
	"strings"
	"testing"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/jackc/pgx/v5/pgconn"
)

// An interrupted share retrieval resumes from a byte already sent, as the
// same download: within its eight resumes and its byte allowance (the file
// plus half of it), only while the link is active, and never for a
// finished retrieval. PostgreSQL refuses resume and finish rows that break
// these rules even when the Go checks are skipped, beside valid controls.
func TestShareRetrievalResumesWithinItsAllowanceAndDatabaseRefusals(t *testing.T) {
	f := newBrowserFixture(t)
	ctx := f.ctx
	credential := secure.Digest([]byte("resume-sharer-credential"))
	if _, err := f.db.ChangeAccount(ctx, f.scope, "create-resume-sharer", AccountCommand{Operation: "create", ID: secure.NewID(), CredentialHash: credential,
		Policy: &AccountPolicy{Label: "sharer", Root: "/", Permissions: []string{"read", "write", "list", "deliver"}}}); err != nil {
		t.Fatal(err)
	}
	sharer := Scope{Tenant: f.scope.Tenant, Partner: f.scope.Partner, TokenHash: credential}
	content := strings.Repeat("resumable manifest line\n", 400) // 9600 bytes
	tx, err := f.db.Begin(ctx, sharer)
	if err != nil {
		t.Fatal(err)
	}
	file := &File{ID: secure.NewID(), Size: int64(len(content)), SHA256: secure.Digest([]byte(content)), Policy: "integrity-only-v1"}
	if err = tx.Accept(ctx, secure.NewID(), Meaning(file.Size, file.SHA256), file); err != nil {
		t.Fatal(err)
	}
	if err = tx.Tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	size, allowance := file.Size, ShareResumeAllowance(file.Size)
	if allowance != size/2 {
		t.Fatal("allowance", allowance)
	}
	issue, err := f.db.CreateShare(ctx, sharer, "resume-share", ShareInput{FileID: file.ID, FileName: "manifest.txt", Recipient: "Acme", ExpiresInSeconds: 3600, MaxDownloads: 1})
	if err != nil {
		t.Fatal(err)
	}
	d, _ := secure.ShareSecretDigest(issue.Secret)
	scope, err := f.db.ShareScope(ctx, f.scope.Tenant, f.scope.Partner, issue.Share.ID, d)
	if err != nil {
		t.Fatal(err)
	}
	id := issue.Share.ID
	inTx := func(do func(*Transaction) error) error {
		t.Helper()
		tx, err := f.db.Begin(ctx, scope)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Tx.Rollback(ctx)
		if err = do(tx); err != nil {
			return err
		}
		return tx.Tx.Commit(ctx)
	}
	var retrieval string
	if err = inTx(func(tx *Transaction) (err error) {
		_, retrieval, err = tx.AdmitShareRetrieval(ctx, id, issue.Passcode)
		return
	}); err != nil {
		t.Fatal(err)
	}
	resume := func(offset int64) error {
		return inTx(func(tx *Transaction) error { return tx.ResumeShareStream(ctx, id, retrieval, offset) })
	}
	row := func() (state string, sent, total int64, resumes int) {
		t.Helper()
		tx, err := f.db.Begin(ctx, scope)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Tx.Rollback(ctx)
		if err = tx.Tx.QueryRow(ctx, `SELECT state,bytes_sent,bytes_total,resumes FROM file_share_retrievals WHERE retrieval_id=$1`, retrieval).Scan(&state, &sent, &total, &resumes); err != nil {
			t.Fatal(err)
		}
		return
	}
	if err = resume(0); !errors.Is(err, ErrShareTicket) {
		t.Fatal("an admitted ticket resumed", err)
	}
	if err = inTx(func(tx *Transaction) error { return tx.StartShareStream(ctx, id, retrieval) }); err != nil {
		t.Fatal(err)
	}
	if err = resume(0); !errors.Is(err, ErrShareTicket) {
		t.Fatal("a running retrieval resumed", err)
	}
	// The first attempt breaks after 6000 bytes.
	if err = f.db.FinishShareRetrieval(ctx, scope, id, retrieval, 6000, size); err != nil {
		t.Fatal(err)
	}
	if st, sent, total, n := row(); st != "interrupted" || sent != 6000 || total != 6000 || n != 0 {
		t.Fatal("interrupted", st, sent, total, n)
	}
	// Beyond the bytes sent, and from a point that would stream past the
	// allowance (6000 + 9600 - 0 > 9600 + 4800), are refused.
	for _, offset := range []int64{6001, 0, -1} {
		if err = resume(offset); !errors.Is(err, ErrShareRange) {
			t.Fatal("resume from", offset, err)
		}
	}
	// From 5000: the same download, bytes 5000 to 7000 this time.
	if err = resume(5000); err != nil {
		t.Fatal(err)
	}
	if err = f.db.FinishShareRetrieval(ctx, scope, id, retrieval, 2000, size); err != nil {
		t.Fatal(err)
	}
	if st, sent, total, n := row(); st != "interrupted" || sent != 7000 || total != 8000 || n != 1 {
		t.Fatal("after one resume", st, sent, total, n)
	}
	// Then to the end: completed, one download used.
	if err = resume(7000); err != nil {
		t.Fatal(err)
	}
	if err = f.db.FinishShareRetrieval(ctx, scope, id, retrieval, size-7000, size); err != nil {
		t.Fatal(err)
	}
	if st, sent, total, n := row(); st != "completed" || sent != size || total != 8000+size-7000 || n != 2 {
		t.Fatal("completed", st, sent, total, n)
	}
	if err = resume(size - 1); !errors.Is(err, ErrShareTicket) {
		t.Fatal("a completed retrieval resumed", err)
	}
	status, err := f.db.ShareStatus(ctx, sharer, id)
	if err != nil || status.Downloads != 1 || len(status.Retrievals) != 1 || status.Retrievals[0].Resumes != 2 || status.Retrievals[0].BytesTotal != 10600 {
		t.Fatal("the creator's view", status, err)
	}

	// A second link, interrupted, then forged rows straight through SQL.
	second, err := f.db.CreateShare(ctx, sharer, "resume-share-2", ShareInput{FileID: file.ID, FileName: "manifest.txt", Recipient: "Acme", ExpiresInSeconds: 3600, MaxDownloads: 2})
	if err != nil {
		t.Fatal(err)
	}
	d, _ = secure.ShareSecretDigest(second.Secret)
	if scope, err = f.db.ShareScope(ctx, f.scope.Tenant, f.scope.Partner, second.Share.ID, d); err != nil {
		t.Fatal(err)
	}
	id = second.Share.ID
	if err = inTx(func(tx *Transaction) (err error) {
		_, retrieval, err = tx.AdmitShareRetrieval(ctx, id, second.Passcode)
		return
	}); err != nil {
		t.Fatal(err)
	}
	if err = inTx(func(tx *Transaction) error { return tx.StartShareStream(ctx, id, retrieval) }); err != nil {
		t.Fatal(err)
	}
	// 5000 bytes streamed: a resume from 0 would bring the total to 14600,
	// past the 14400 the file and its allowance permit.
	if err = f.db.FinishShareRetrieval(ctx, scope, id, retrieval, 5000, size); err != nil {
		t.Fatal(err)
	}
	var pg *pgconn.PgError
	forgeResume := func(offset, eventOffset int64, resumes int) error {
		return inTx(func(tx *Transaction) error {
			event, err := tx.Append(ctx, "FileShareRetrievalResumed", id, map[string]any{"retrieval_id": retrieval, "offset": eventOffset})
			if err != nil {
				return err
			}
			_, err = tx.Tx.Exec(ctx, `UPDATE file_share_retrievals SET state='started',started_event_id=$2,started_at=clock_timestamp(),resumes=$3,resume_offset=$4,finished_event_id=NULL,finished_at=NULL WHERE retrieval_id=$1`,
				retrieval, event, resumes, offset)
			return err
		})
	}
	for name, forged := range map[string][3]int64{
		"beyond the bytes sent":          {5001, 5001, 1},
		"past the allowance":             {0, 0, 1},
		"an event naming another offset": {3000, 2999, 1},
		"skipping a resume count":        {3000, 3000, 2},
	} {
		if err = forgeResume(forged[0], forged[1], int(forged[2])); !errors.As(err, &pg) || pg.Code != "23514" {
			t.Fatal("PostgreSQL accepted a resume", name, err)
		}
	}
	if err = forgeResume(3000, 3000, 1); err != nil {
		t.Fatal("the valid control resume was refused", err)
	}
	forgeFinish := func(state string, sent, total int64) error {
		return inTx(func(tx *Transaction) error {
			event, err := tx.Append(ctx, "FileShareRetrievalFinished", id, map[string]any{"retrieval_id": retrieval, "state": state, "bytes_sent": sent, "bytes_total": total})
			if err != nil {
				return err
			}
			_, err = tx.Tx.Exec(ctx, `UPDATE file_share_retrievals SET state=$2,bytes_sent=$3,bytes_total=$4,finished_event_id=$5,finished_at=clock_timestamp() WHERE retrieval_id=$1`, retrieval, state, sent, total, event)
			return err
		})
	}
	// After resuming at 3000 with 5000 sent and 5000 streamed: writing 2000
	// more gives sent 5000 (the prefix already reached), total 7000.
	for name, forged := range map[string]struct {
		state       string
		sent, total int64
	}{
		"a prefix that does not follow": {"interrupted", 6000, 7000},
		"completed short of the end":    {"completed", 5000, 7000},
		"a shorter prefix than before":  {"interrupted", 4500, 6500},
		"more bytes than remain":        {"completed", size, 5000 + size - 3000 + 1},
	} {
		if err = forgeFinish(forged.state, forged.sent, forged.total); !errors.As(err, &pg) || pg.Code != "23514" {
			t.Fatal("PostgreSQL accepted a finish", name, err)
		}
	}
	if err = forgeFinish("interrupted", 5000, 7000); err != nil {
		t.Fatal("the valid control finish was refused", err)
	}
	// A recalled link cannot resume, even straight through SQL.
	if _, err = f.db.RecallShare(ctx, sharer, "recall-resume-share", id); err != nil {
		t.Fatal(err)
	}
	if err = resume(5000); !errors.Is(err, ErrShareRecalled) {
		t.Fatal("a recalled link resumed", err)
	}
	if err = forgeResume(5000, 5000, 2); !errors.As(err, &pg) || pg.Code != "23514" {
		t.Fatal("PostgreSQL resumed a recalled link", err)
	}
}

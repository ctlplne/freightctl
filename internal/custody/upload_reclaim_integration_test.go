//go:build integration

package custody_test

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/store"
)

const reclaimPiece = 64 << 10

// sendPieces opens a ticket for data and appends it in 64 KiB pieces.
func sendPieces(t *testing.T, f *fixture, s *custody.Service, scope store.Scope, name, digest string, data []byte) string {
	t.Helper()
	return sendSome(t, f, s, scope, name, digest, int64(len(data)), data)
}

// sendSome opens a ticket for size bytes but appends only data, the start
// of the file, as a sender does that stops part way.
func sendSome(t *testing.T, f *fixture, s *custody.Service, scope store.Scope, name, digest string, size int64, data []byte) string {
	t.Helper()
	created, err := s.CreateUpload(f.ctx, scope, name+"-create", custody.CreateUpload{Path: "/" + name, Size: size, SHA256: digest})
	if err != nil {
		t.Fatal(name, err)
	}
	for offset := 0; offset < len(data); offset += reclaimPiece {
		part := data[offset:min(offset+reclaimPiece, len(data))]
		if _, err = s.AppendUpload(f.ctx, scope, created.Upload.ID, name+"-"+strconv.Itoa(offset), int64(offset), int64(len(part)), secure.Digest(part), bytes.NewReader(part)); err != nil {
			t.Fatal(name, "piece at", offset, err)
		}
	}
	return created.Upload.ID
}

// piecePaths names the sealed files that hold an upload's pieces.
func piecePaths(t *testing.T, f *fixture, scope store.Scope, id string) []string {
	t.Helper()
	tx, err := f.db.Begin(f.ctx, scope)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Tx.Rollback(f.ctx)
	chunks, err := tx.UploadChunks(f.ctx, id)
	if err != nil || len(chunks) == 0 {
		t.Fatal("no piece records", err)
	}
	paths := make([]string, 0, len(chunks))
	for _, c := range chunks {
		paths = append(paths, filepath.Join(f.root, custody.Name(scope.Tenant, scope.Partner, c.ObjectID)))
	}
	return paths
}

// crashBeforeRemoval puts a finished upload back into the state a crash
// right after its last commit leaves: its pieces on the disk, marked as
// spare but not yet removed. Only the test's administrator can do this,
// around the guard.
func crashBeforeRemoval(t *testing.T, f *fixture, scope store.Scope, id string, content []byte) {
	t.Helper()
	tx, err := f.admin.Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(f.ctx)
	if _, err = tx.Exec(f.ctx, `SET LOCAL session_replication_role=replica`); err != nil {
		t.Fatal(err)
	}
	tag, err := tx.Exec(f.ctx, `UPDATE upload_piece_reclaims SET state='removing',finished_event_id=NULL,finished_at=NULL WHERE upload_id=$1 AND state='removed'`, id)
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatal("no finished reclaim to undo", err)
	}
	if err = tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	for i, path := range piecePaths(t, f, scope, id) {
		if err = os.WriteFile(path, content[i*reclaimPiece:min((i+1)*reclaimPiece, len(content))], 0o400); err != nil {
			t.Fatal(err)
		}
	}
}

func present(t *testing.T, paths []string) int {
	t.Helper()
	n := 0
	for _, path := range paths {
		if _, err := os.Lstat(path); err == nil {
			n++
		} else if !os.IsNotExist(err) {
			t.Fatal(err)
		}
	}
	return n
}

func reclaimState(t *testing.T, f *fixture, scope store.Scope, id string) (state string, pieces int, size int64) {
	t.Helper()
	tx, err := f.db.Begin(f.ctx, scope)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Tx.Rollback(f.ctx)
	if err = tx.Tx.QueryRow(f.ctx, `SELECT state,piece_count,piece_bytes FROM upload_piece_reclaims WHERE upload_id=$1`, id).Scan(&state, &pieces, &size); err != nil {
		t.Fatal(id, err)
	}
	return state, pieces, size
}

func counts(t *testing.T, f *fixture, s *custody.Service) *custody.Reconciliation {
	t.Helper()
	report, err := s.Reconcile(f.ctx, f.a)
	if err != nil {
		t.Fatal(err)
	}
	return report
}

func TestFinishedUploadsGiveBackTheirPieces(t *testing.T) {
	f := setup(t)
	content := bytes.Repeat([]byte("p"), 2*reclaimPiece)
	digest := secure.Digest(content)
	// Room for three and a half copies of the file. A second upload needs
	// its own pieces and its assembled copy beside the first file: three
	// copies, but four if the first upload had kept its pieces.
	s := &custody.Service{DB: f.db, Disk: f.service.Disk, MaxFile: 1 << 20, MaxStored: 7 * reclaimPiece}

	first := sendPieces(t, f, s, f.a, "first.bin", digest, content)
	pieces := piecePaths(t, f, f.a, first)
	if n := present(t, pieces); n != 2 {
		t.Fatalf("%d of 2 pieces on disk before completion", n)
	}
	done, err := s.CompleteUpload(f.ctx, f.a, first, "first-complete")
	if err != nil {
		t.Fatal(err)
	}
	if n := present(t, pieces); n != 0 {
		t.Fatalf("%d pieces still on disk after the file was accepted", n)
	}
	if state, n, size := reclaimState(t, f, f.a, first); state != "removed" || n != 2 || size != int64(len(content)) {
		t.Fatalf("reclaim record: %s %d %d", state, n, size)
	}
	if entries := payloadEntries(t, f.root); len(entries) != 1 {
		t.Fatalf("%d objects for one accepted file", len(entries))
	}
	// The evidence of every piece stays, and the finished ticket still
	// reads and replays as before.
	if view, err := s.UploadStatus(f.ctx, f.a, first); err != nil || view.State != "completed" || view.Chunks != 2 || view.FileID != done.File.ID {
		t.Fatalf("status after the reclaim: %+v %v", view, err)
	}
	if again, err := s.CompleteUpload(f.ctx, f.a, first, "first-complete"); err != nil || !again.Replayed || again.File.ID != done.File.ID {
		t.Fatal("completion replay after the reclaim", err)
	}
	if report := counts(t, f, s); !report.Consistent || report.Counts["verified"] != 1 || len(report.Counts) != 1 {
		t.Fatalf("reconcile after the reclaim: %+v", report.Counts)
	}

	second := sendPieces(t, f, s, f.a, "second.bin", digest, content)
	if _, err = s.CompleteUpload(f.ctx, f.a, second, "second-complete"); err != nil {
		t.Fatal("the store filled up with the pieces of a finished upload:", err)
	}
	_, stream, err := s.DownloadPath(f.ctx, f.a, "/second.bin")
	if err != nil {
		t.Fatal(err)
	}
	saved, err := io.ReadAll(stream)
	stream.Close()
	if err != nil || !bytes.Equal(saved, content) {
		t.Fatal("bytes after the reclaim", err)
	}

	// An aborted ticket's pieces go too, and so do those of a ticket whose
	// bytes did not match its declared SHA-256.
	aborted := sendPieces(t, f, s, f.a, "aborted.bin", digest, content[:reclaimPiece])
	gone := piecePaths(t, f, f.a, aborted)
	if _, err = s.AbortUpload(f.ctx, f.a, aborted, "abort"); err != nil {
		t.Fatal(err)
	}
	rejected := sendPieces(t, f, s, f.a, "rejected.bin", secure.Digest([]byte("something else")), content[:reclaimPiece])
	gone = append(gone, piecePaths(t, f, f.a, rejected)...)
	if _, err = s.CompleteUpload(f.ctx, f.a, rejected, "reject"); !errors.Is(err, custody.ErrIntegrity) {
		t.Fatal("wrong bytes were not rejected", err)
	}
	if n := present(t, gone); n != 0 {
		t.Fatalf("%d pieces of aborted and rejected uploads still on disk", n)
	}
	for _, id := range []string{aborted, rejected} {
		if state, _, _ := reclaimState(t, f, f.a, id); state != "removed" {
			t.Fatal("reclaim record of", id, state)
		}
	}

	// Deleting a file later records only what it removed: the accepted
	// object, since the pieces are already gone.
	one := int64(1)
	pathCommand(t, f, "remove-first", store.PathCommand{Operation: "remove", Path: "/first.bin", ExpectedRevision: &one})
	deletion, err := s.DeleteFile(f.ctx, f.a, "delete-first", done.File.ID, "operator")
	if err != nil || deletion.Deletion.State != "deleted" || deletion.Deletion.ObjectCount != 1 {
		t.Fatalf("deletion after the reclaim: %+v %v", deletion, err)
	}
}

// A crash between the end of an upload and the removal of its pieces: the
// ending transaction already marked them, so nothing is lost or misread, and
// the same account's next upload removes them.
func TestPiecesLeftByACrashAreRemovedByTheNextUpload(t *testing.T) {
	f := setup(t)
	s := f.service
	content := bytes.Repeat([]byte("c"), 2*reclaimPiece+1)
	left := sendPieces(t, f, s, f.a, "left.bin", secure.Digest(content), content)
	pieces := piecePaths(t, f, f.a, left)
	// End the ticket in the database alone, as if the process died before
	// it touched the disk.
	tx, err := f.db.Begin(f.ctx, f.a)
	if err != nil {
		t.Fatal(err)
	}
	u, err := tx.Upload(f.ctx, left)
	if err != nil {
		t.Fatal(err)
	}
	next := *u
	next.State, next.Revision = "aborted", u.Revision+1
	if err = tx.SaveUpload(f.ctx, u, &next, "UploadAborted", nil); err != nil {
		t.Fatal(err)
	}
	if err = tx.Tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	if state, _, _ := reclaimState(t, f, f.a, left); state != "removing" {
		t.Fatal("ending a ticket did not mark its pieces:", state)
	}
	// Half the pieces are gone already: still accounted for, not missing.
	if err = os.Remove(pieces[0]); err != nil {
		t.Fatal(err)
	}
	if report := counts(t, f, s); !report.Consistent || report.Counts["reclaim_pending"] != 3 || report.Counts["missing_checkpoint_bytes"] != 0 {
		t.Fatalf("reconcile with a reclaim pending: %v %+v", report.Consistent, report.Counts)
	}
	// Another account's upload is not this account's business.
	other := restrictedIdentity(t, f, []string{"read", "write", "list"}, "/")
	if _, err = s.CreateUpload(f.ctx, other, "other", custody.CreateUpload{Path: "/other.bin", Size: 1, SHA256: secure.Digest([]byte("x"))}); err != nil {
		t.Fatal(err)
	}
	if n := present(t, pieces); n != 2 {
		t.Fatalf("another account's upload left %d of 2 remaining pieces", n)
	}
	if _, err = s.CreateUpload(f.ctx, f.a, "next", custody.CreateUpload{Path: "/next.bin", Size: 1, SHA256: secure.Digest([]byte("x"))}); err != nil {
		t.Fatal(err)
	}
	if n := present(t, pieces); n != 0 {
		t.Fatalf("%d leftover pieces after the account's next upload", n)
	}
	if state, _, _ := reclaimState(t, f, f.a, left); state != "removed" {
		t.Fatal("leftover reclaim not recorded:", state)
	}
	// Storage restored from an older backup brings a piece back: named, not
	// mistaken for unknown bytes.
	if err = os.WriteFile(pieces[1], content[reclaimPiece:2*reclaimPiece], 0o400); err != nil {
		t.Fatal(err)
	}
	if report := counts(t, f, s); report.Consistent || report.Counts["reclaimed_bytes_present"] != 1 || report.Counts["unreferenced_bytes"] != 0 {
		t.Fatalf("reconcile with a restored piece: %v %+v", report.Consistent, report.Counts)
	}
}

func TestDatabaseRefusesFalseReclaimRecords(t *testing.T) {
	f := setup(t)
	content := bytes.Repeat([]byte("g"), reclaimPiece)
	open := sendPieces(t, f, f.service, f.a, "open.bin", secure.Digest(content), content)
	ended := sendPieces(t, f, f.service, f.a, "ended.bin", secure.Digest(content), content)
	tx, err := f.db.Begin(f.ctx, f.a)
	if err != nil {
		t.Fatal(err)
	}
	u, err := tx.Upload(f.ctx, ended)
	if err != nil {
		t.Fatal(err)
	}
	next := *u
	next.State, next.Revision = "aborted", u.Revision+1
	if err = tx.SaveUpload(f.ctx, u, &next, "UploadAborted", nil); err != nil {
		t.Fatal(err)
	}
	if err = tx.Tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	empty, err := f.service.CreateUpload(f.ctx, f.a, "empty", custody.CreateUpload{Path: "/empty.bin", Size: 1, SHA256: secure.Digest([]byte("x"))})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.service.AbortUpload(f.ctx, f.a, empty.Upload.ID, "abort-empty"); err != nil {
		t.Fatal(err)
	}
	// Creating the next ticket removed the leftover above, so its record
	// is finished; every attempt to forge or reopen a record must fail.
	insert := `INSERT INTO upload_piece_reclaims(tenant_id,partner_id,upload_id,actor_id,storage_id,piece_count,piece_bytes,state,started_event_id,started_at)
		SELECT u.tenant_id,u.partner_id,u.upload_id,u.actor_id,u.storage_id,$2,$3,'removing',u.changed_event_id,e.happened_at FROM upload_sessions u JOIN events e ON (e.tenant_id,e.partner_id,e.event_id)=(u.tenant_id,u.partner_id,u.changed_event_id) WHERE u.upload_id=$1`
	for _, c := range []struct {
		name, code, statement string
		args                  []any
	}{
		{"an open upload's pieces", "23514", insert, []any{open, 1, reclaimPiece}},
		{"pieces an aborted ticket never held", "23514", insert, []any{empty.Upload.ID, 1, 1}},
		{"a second record", "23505", insert, []any{ended, 1, reclaimPiece}},
		{"an unmarked finish", "23514", `UPDATE upload_piece_reclaims SET finished_at=finished_at WHERE upload_id=$1`, []any{ended}},
		{"other columns", "42501", `UPDATE upload_piece_reclaims SET piece_count=2 WHERE upload_id=$1`, []any{ended}},
		{"erasing the record", "42501", `DELETE FROM upload_piece_reclaims WHERE upload_id=$1`, []any{ended}},
	} {
		tx, err := f.db.Begin(f.ctx, f.a)
		if err != nil {
			t.Fatal(err)
		}
		_, err = tx.Tx.Exec(f.ctx, c.statement, c.args...)
		tx.Tx.Rollback(f.ctx)
		if err == nil {
			t.Fatal("database accepted", c.name)
		}
		sqlState(t, err, c.code)
	}

	// Finishing needs the exact event: another kind, or other counts, fail.
	pending := sendPieces(t, f, f.service, f.a, "pending.bin", secure.Digest(content), content)
	finish := func(kind string, payload map[string]any, scope store.Scope) (int64, error) {
		tx, err := f.db.Begin(f.ctx, f.a)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Tx.Rollback(f.ctx)
		u, err := tx.Upload(f.ctx, pending)
		if err != nil {
			t.Fatal(err)
		}
		next := *u
		next.State, next.Revision = "aborted", u.Revision+1
		if err = tx.SaveUpload(f.ctx, u, &next, "UploadAborted", nil); err != nil {
			t.Fatal(err)
		}
		event, err := tx.Append(f.ctx, kind, pending, payload)
		if err != nil {
			t.Fatal(err)
		}
		if scope.TokenHash != f.a.TokenHash {
			if err = tx.Tx.Commit(f.ctx); err != nil {
				t.Fatal(err)
			}
			if tx, err = f.db.Begin(f.ctx, scope); err != nil {
				t.Fatal(err)
			}
			defer tx.Tx.Rollback(f.ctx)
		}
		tag, err := tx.Tx.Exec(f.ctx, `UPDATE upload_piece_reclaims SET state='removed',finished_event_id=$2,finished_at=(SELECT happened_at FROM events WHERE event_id=$2) WHERE upload_id=$1`, pending, event)
		return tag.RowsAffected(), err
	}
	right := map[string]any{"storage_id": f.service.Disk.Identity(), "piece_count": 1, "piece_bytes": reclaimPiece}
	for name, c := range map[string]struct {
		kind    string
		payload map[string]any
	}{
		"another event":       {"UploadAborted", right},
		"another piece count": {"UploadPiecesReclaimed", map[string]any{"storage_id": f.service.Disk.Identity(), "piece_count": 2, "piece_bytes": reclaimPiece}},
		"another store":       {"UploadPiecesReclaimed", map[string]any{"storage_id": secure.NewID(), "piece_count": 1, "piece_bytes": reclaimPiece}},
	} {
		if _, err := finish(c.kind, c.payload, f.a); err == nil {
			t.Fatal("finished with", name)
		} else {
			sqlState(t, err, "23514")
		}
	}
	// Another account in the partner may see nothing to finish.
	other := restrictedIdentity(t, f, []string{"read", "write", "list"}, "/")
	if n, err := finish("UploadPiecesReclaimed", right, other); err != nil || n != 0 {
		t.Fatalf("another account changed the record: %d rows, %v", n, err)
	}
}

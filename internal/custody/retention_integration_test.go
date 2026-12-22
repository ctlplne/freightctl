//go:build integration

package custody_test

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/jackc/pgx/v5/pgconn"
)

func objectPresent(t *testing.T, f *fixture, id string) bool {
	t.Helper()
	_, err := os.Lstat(filepath.Join(f.root, custody.Name(f.a.Tenant, f.a.Partner, id)))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	return err == nil
}

// Retention refuses deletion inside the minimum period, under a legal hold
// or while the file is in use; a permitted deletion removes the file's bytes
// and every copy (including another actor's upload checkpoints), keeps the
// size and digest as evidence, makes the file unavailable everywhere, and
// survives a crash between its two phases.
func TestRetentionDeletesEveryCopyOnlyWhenPolicyHoldAndUseAllow(t *testing.T) {
	f := setup(t)
	ctx := f.ctx
	raw := []byte("retained raw bytes")
	file, _, err := f.service.Accept(ctx, f.a, "retention-raw", int64(len(raw)), secure.Digest(raw), bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}

	// Versioned policy with optimistic revision and idempotent replay.
	hour := store.RetentionPolicyCommand{ExpectedRevision: 0, MinimumSeconds: 3600}
	p, err := f.db.SetRetentionPolicy(ctx, f.a, "policy-1", hour)
	if err != nil || p.Replayed || p.Policy == nil || p.Policy.Revision != 1 || p.Policy.MinimumSeconds != 3600 {
		t.Fatalf("policy: %+v %v", p, err)
	}
	if again, err := f.db.SetRetentionPolicy(ctx, f.a, "policy-1", hour); err != nil || !again.Replayed || again.Policy.Revision != 1 {
		t.Fatalf("policy replay: %+v %v", again, err)
	}
	if _, err = f.db.SetRetentionPolicy(ctx, f.a, "policy-1", store.RetentionPolicyCommand{MinimumSeconds: 60}); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("reused key with new meaning: %v", err)
	}
	if _, err = f.db.SetRetentionPolicy(ctx, f.a, "policy-stale", store.RetentionPolicyCommand{ExpectedRevision: 0}); !errors.Is(err, store.ErrRevision) {
		t.Fatalf("stale policy revision: %v", err)
	}
	if v, err := f.db.FileRetention(ctx, f.a, file.ID); err != nil || v.State != "retained" || !v.DeletableFrom.Equal(v.AcceptedAt.Add(3600e9)) {
		t.Fatalf("retained view: %+v %v", v, err)
	}
	if _, err = f.service.DeleteFile(ctx, f.a, "delete-early", file.ID, "operator"); !errors.Is(err, store.ErrRetentionPeriod) {
		t.Fatalf("deleted inside the minimum period: %v", err)
	}
	// The database refuses the same thing when Go is bypassed.
	directDeletion(t, f, file.ID, "minimum retention not reached")
	if _, err = f.db.SetRetentionPolicy(ctx, f.a, "policy-2", store.RetentionPolicyCommand{ExpectedRevision: 1, MinimumSeconds: 0}); err != nil {
		t.Fatal(err)
	}

	// A legal hold wins over an expired minimum, and is released only once.
	hold, err := f.db.PlaceLegalHold(ctx, f.a, "hold-1", file.ID, "CASE-2026/17")
	if err != nil || hold.Hold == nil || hold.Hold.CaseReference != "CASE-2026/17" {
		t.Fatalf("hold: %+v %v", hold, err)
	}
	if _, err = f.db.PlaceLegalHold(ctx, f.a, "hold-bad", file.ID, "has spaces"); !errors.Is(err, store.ErrRetentionInput) {
		t.Fatalf("free-text case reference accepted: %v", err)
	}
	if v, err := f.db.FileRetention(ctx, f.a, file.ID); err != nil || v.State != "held" || len(v.Holds) != 1 {
		t.Fatalf("held view: %+v %v", v, err)
	}
	if _, err = f.service.DeleteFile(ctx, f.a, "delete-held", file.ID, "operator"); !errors.Is(err, store.ErrLegalHold) {
		t.Fatalf("deleted under hold: %v", err)
	}
	directDeletion(t, f, file.ID, "legal hold active")
	reader := restrictedIdentity(t, f, []string{"read", "list", "inspect"}, "/")
	if _, err = f.db.ReleaseLegalHold(ctx, reader, "release-reader", hold.Hold.ID); !errors.Is(err, store.ErrForbidden) {
		t.Fatalf("reader released a hold: %v", err)
	}
	if _, err = f.service.DeleteFile(ctx, reader, "delete-reader", file.ID, "operator"); !errors.Is(err, store.ErrForbidden) {
		t.Fatalf("reader deleted: %v", err)
	}
	if _, err = f.db.SetRetentionPolicy(ctx, reader, "policy-reader", store.RetentionPolicyCommand{ExpectedRevision: 2}); !errors.Is(err, store.ErrForbidden) {
		t.Fatalf("reader changed policy: %v", err)
	}
	if v, err := f.db.FileRetention(ctx, reader, file.ID); err != nil || v.State != "held" {
		t.Fatalf("inspector view: %+v %v", v, err)
	}
	if _, err = f.db.ReleaseLegalHold(ctx, f.a, "release-1", hold.Hold.ID); err != nil {
		t.Fatal(err)
	}
	if _, err = f.db.ReleaseLegalHold(ctx, f.a, "release-2", hold.Hold.ID); !errors.Is(err, store.ErrState) {
		t.Fatalf("hold released twice: %v", err)
	}

	// Deletion removes the bytes and keeps the evidence.
	if !objectPresent(t, f, file.ID) {
		t.Fatal("accepted object missing before deletion")
	}
	r, err := f.service.DeleteFile(ctx, f.a, "delete-raw", file.ID, "operator")
	if err != nil || r.Deletion == nil || r.Deletion.State != "deleted" || r.Deletion.ObjectCount != 1 || r.Deletion.CompletedAt == nil || *r.Deletion.PolicyRevision != 2 {
		t.Fatalf("deletion: %+v %v", r, err)
	}
	if objectPresent(t, f, file.ID) {
		t.Fatal("bytes still on disk after deletion")
	}
	if again, err := f.service.DeleteFile(ctx, f.a, "delete-raw", file.ID, "operator"); err != nil || !again.Replayed || again.Deletion.State != "deleted" {
		t.Fatalf("deletion replay: %+v %v", again, err)
	}
	if _, stream, err := f.service.Download(ctx, f.a, file.ID); !errors.Is(err, store.ErrFileDeleted) || !errors.Is(err, store.ErrState) {
		if stream != nil {
			stream.Close()
		}
		t.Fatalf("deleted file downloadable: %v", err)
	}
	if v, err := f.db.FileRetention(ctx, f.a, file.ID); err != nil || v.State != "deleted" || v.SHA256 != secure.Digest(raw) || v.Size != int64(len(raw)) {
		t.Fatalf("deleted view lost evidence: %+v %v", v, err)
	}
	if _, err = f.db.PlaceLegalHold(ctx, f.a, "hold-after", file.ID, "CASE-late"); !errors.Is(err, store.ErrFileDeleted) {
		t.Fatalf("hold on deleted bytes: %v", err)
	}
	if _, err = f.service.PathCommand(ctx, f.a, "publish-deleted", store.PathCommand{Operation: "publish", Path: "/revived", FileID: file.ID}); err == nil {
		t.Fatal("deleted file published to a path")
	}
	if fileAvailableSQL(t, f, file.ID) {
		t.Fatal("SQL availability gate still offers deleted bytes")
	}
	report, err := f.service.Reconcile(ctx, f.a)
	if err != nil || !report.Consistent || report.Counts["deleted"] != 1 {
		t.Fatalf("reconcile after deletion: %+v %v", report, err)
	}
	// The record cannot be rewound or erased through the runtime role.
	tx, err := f.db.Begin(ctx, f.a)
	if err != nil {
		t.Fatal(err)
	}
	var pg *pgconn.PgError
	_, err = tx.Tx.Exec(ctx, `UPDATE file_deletions SET state='removing' WHERE file_id=$1`, file.ID)
	tx.Tx.Rollback(ctx)
	if !errors.As(err, &pg) || !strings.Contains(pg.Message, "may only complete once") {
		t.Fatalf("deletion rewound: %v", err)
	}
	tx, err = f.db.Begin(ctx, f.a)
	if err != nil {
		t.Fatal(err)
	}
	_, err = tx.Tx.Exec(ctx, `DELETE FROM file_deletions WHERE file_id=$1`, file.ID)
	tx.Tx.Rollback(ctx)
	if err == nil {
		t.Fatal("deletion record erased")
	}

	// Another actor's resumable upload: until they are removed, its pieces
	// hold copies of the content and are invisible to the administrator
	// under row security, yet deletion must find and remove them. A crash
	// right after the upload finished leaves them exactly so.
	writer := restrictedIdentity(t, f, []string{"read", "write", "list"}, "/")
	data := bytes.Repeat([]byte("w"), 128<<10)
	created, err := f.service.CreateUpload(ctx, writer, "w-create", custody.CreateUpload{Path: "/writer.bin", Size: int64(len(data)), SHA256: secure.Digest(data)})
	if err != nil {
		t.Fatal(err)
	}
	for i, part := range [][]byte{data[:64<<10], data[64<<10:]} {
		if _, err = f.service.AppendUpload(ctx, writer, created.Upload.ID, "w-part-"+string(rune('a'+i)), int64(i*(64<<10)), int64(len(part)), secure.Digest(part), bytes.NewReader(part)); err != nil {
			t.Fatal(err)
		}
	}
	done, err := f.service.CompleteUpload(ctx, writer, created.Upload.ID, "w-complete")
	if err != nil || done.File == nil {
		t.Fatalf("upload: %+v %v", done, err)
	}
	crashBeforeRemoval(t, f, writer, created.Upload.ID, data)
	payloads := len(payloadEntries(t, f.root))
	var busy *store.InUseError
	if _, err = f.service.DeleteFile(ctx, f.a, "delete-current", done.File.ID, "operator"); !errors.As(err, &busy) || busy.Reason != "current_path" {
		t.Fatalf("deleted a file that is a current path: %v", err)
	}
	first := int64(1)
	directDeletion(t, f, done.File.ID, "file in use: current_path")
	pathCommand(t, f, "remove-writer", store.PathCommand{Operation: "remove", Path: "/writer.bin", ExpectedRevision: &first})
	r, err = f.service.DeleteFile(ctx, f.a, "delete-writer", done.File.ID, "operator")
	if err != nil || r.Deletion.State != "deleted" || r.Deletion.ObjectCount != 3 {
		t.Fatalf("cross-actor deletion: %+v %v", r, err)
	}
	if got := len(payloadEntries(t, f.root)); got != payloads-3 {
		t.Fatalf("payload objects %d -> %d; checkpoints survived", payloads, got)
	}

	// A crash after phase one: the file is already unavailable, reconcile
	// shows the pending removal, and any authorized caller resumes it.
	third := []byte("interrupted deletion")
	pending, _, err := f.service.Accept(ctx, f.a, "retention-pending", int64(len(third)), secure.Digest(third), bytes.NewReader(third))
	if err != nil {
		t.Fatal(err)
	}
	started, err := f.db.StartFileDeletion(ctx, f.a, "start-only", pending.ID, "operator")
	if err != nil || started.Deletion.State != "removing" {
		t.Fatalf("phase one: %+v %v", started, err)
	}
	if _, stream, err := f.service.Download(ctx, f.a, pending.ID); !errors.Is(err, store.ErrFileDeleted) {
		if stream != nil {
			stream.Close()
		}
		t.Fatalf("file usable while removing: %v", err)
	}
	if report, err = f.service.Reconcile(ctx, f.a); err != nil || report.Consistent || report.Counts["deletion_pending"] != 1 {
		t.Fatalf("pending deletion hidden from reconcile: %+v %v", report, err)
	}
	if r, err = f.service.DeleteFile(ctx, f.a, "resume", pending.ID, "operator"); err != nil || r.Deletion.State != "deleted" || objectPresent(t, f, pending.ID) {
		t.Fatalf("resume: %+v %v", r, err)
	}
	if report, err = f.service.Reconcile(ctx, f.a); err != nil || !report.Consistent || report.Counts["deleted"] != 5 {
		t.Fatalf("reconcile after resume: %+v %v", report, err)
	}

	// Expiry: a file is never swept before its policy says so.
	week := int64(7 * 24 * 3600)
	if _, err = f.db.SetRetentionPolicy(ctx, f.a, "policy-3", store.RetentionPolicyCommand{ExpectedRevision: 2, MinimumSeconds: 0, ExpireAfterSeconds: &week}); err != nil {
		t.Fatal(err)
	}
	fresh := []byte("fresh")
	young, _, err := f.service.Accept(ctx, f.a, "retention-young", int64(len(fresh)), secure.Digest(fresh), bytes.NewReader(fresh))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.service.DeleteFile(ctx, f.a, "expire-young", young.ID, "retention_expired"); !errors.Is(err, store.ErrRetentionPeriod) {
		t.Fatalf("young file expired: %v", err)
	}
	sweep, err := f.service.SweepExpiredFiles(ctx, f.a, "sweep-1", 10)
	if err != nil || len(sweep.Deleted) != 0 || !objectPresent(t, f, young.ID) {
		t.Fatalf("sweep removed unexpired files: %+v %v", sweep, err)
	}
	// Simulated passage of time: the administrator moves three new files'
	// acceptance events eight days back (the runtime role cannot). The sweep
	// then deletes the plain one. Held and in-use files are not candidates at
	// all, so they never use up the sweep's limit.
	aged := func(key, content string, path string) *store.File {
		t.Helper()
		data := []byte(content)
		var file *store.File
		var err error
		if path == "" {
			file, _, err = f.service.Accept(ctx, f.a, key, int64(len(data)), secure.Digest(data), bytes.NewReader(data))
		} else {
			file, _, err = f.service.AcceptAt(ctx, f.a, key, int64(len(data)), secure.Digest(data), bytes.NewReader(data), custody.UploadTarget{Path: path})
		}
		if err != nil {
			t.Fatal(err)
		}
		if tag, err := f.admin.Exec(ctx, `UPDATE events SET happened_at=happened_at-interval '8 days' WHERE tenant_id=$1 AND partner_id=$2 AND event_id=(SELECT accepted_event_id FROM files WHERE file_id=$3)`, f.a.Tenant, f.a.Partner, file.ID); err != nil || tag.RowsAffected() != 1 {
			t.Fatalf("backdate: %v", err)
		}
		return file
	}
	expired, heldOld, pathOld := aged("aged-plain", "aged plain", ""), aged("aged-held", "aged held", ""), aged("aged-path", "aged at a path", "/aged.bin")
	if v, err := f.db.FileRetention(ctx, f.a, expired.ID); err != nil || v.State != "expired" {
		t.Fatalf("aged view: %+v %v", v, err)
	}
	if _, err = f.db.PlaceLegalHold(ctx, f.a, "hold-aged", heldOld.ID, "CASE-aged"); err != nil {
		t.Fatal(err)
	}
	sweep, err = f.service.SweepExpiredFiles(ctx, f.a, "sweep-2", 10)
	if err != nil || len(sweep.Deleted) != 1 || sweep.Deleted[0] != expired.ID || len(sweep.Skipped) != 0 || objectPresent(t, f, expired.ID) || !objectPresent(t, f, heldOld.ID) || !objectPresent(t, f, pathOld.ID) {
		t.Fatalf("sweep: %+v %v", sweep, err)
	}
	if v, err := f.db.FileRetention(ctx, f.a, expired.ID); err != nil || v.State != "deleted" || v.Deletion.Reason != "retention_expired" {
		t.Fatalf("swept view: %+v %v", v, err)
	}
	if again, err := f.service.SweepExpiredFiles(ctx, f.a, "sweep-2", 10); err != nil || len(again.Deleted) != 0 || len(again.Skipped) != 0 {
		t.Fatalf("repeated sweep: %+v %v", again, err)
	}
	if !strings.Contains(store.ErrFileDeleted.Error(), "retention") {
		t.Fatal("deleted error text")
	}
}

// directDeletion inserts a deletion row straight through the runtime role,
// skipping every Go check, and requires the database to refuse it for the
// named reason.
func directDeletion(t *testing.T, f *fixture, file, reason string) {
	t.Helper()
	tx, err := f.db.Begin(f.ctx, f.a)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Tx.Rollback(f.ctx)
	var event string
	if err = tx.Tx.QueryRow(f.ctx, `SELECT accepted_event_id FROM files WHERE file_id=$1`, file).Scan(&event); err != nil {
		t.Fatal(err)
	}
	_, err = tx.Tx.Exec(f.ctx, `INSERT INTO file_deletions(tenant_id,partner_id,file_id,reason,policy_revision,objects,state,actor_id,requested_event_id) VALUES($1,$2,$3,'operator',(SELECT max(revision) FROM retention_policies),'[{}]','removing',$4,$5)`,
		f.a.Tenant, f.a.Partner, file, tx.Actor, event)
	var pg *pgconn.PgError
	if !errors.As(err, &pg) || pg.Code != "23514" || !strings.Contains(pg.Message, reason) {
		t.Fatalf("direct deletion insert: want %q, got %v", reason, err)
	}
}

func fileAvailableSQL(t *testing.T, f *fixture, file string) bool {
	t.Helper()
	tx, err := f.db.Begin(f.ctx, f.a)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Tx.Rollback(f.ctx)
	var ok bool
	if err = tx.Tx.QueryRow(f.ctx, `SELECT freightctl_file_available($1,$2,$3)`, f.a.Tenant, f.a.Partner, file).Scan(&ok); err != nil {
		t.Fatal(err)
	}
	return ok
}

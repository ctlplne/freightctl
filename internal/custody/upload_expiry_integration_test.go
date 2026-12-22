//go:build integration

package custody_test

import (
	"bytes"
	"errors"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/store"
)

// expireAgo moves a ticket's end into the past. Real tickets live at least
// an hour, so the tests' administrator does this around the guard.
func expireAgo(t *testing.T, f *fixture, id string, ago time.Duration) {
	t.Helper()
	tx, err := f.admin.Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(f.ctx)
	if _, err = tx.Exec(f.ctx, `SET LOCAL session_replication_role=replica`); err != nil {
		t.Fatal(err)
	}
	tag, err := tx.Exec(f.ctx, `UPDATE upload_sessions SET expires_at=clock_timestamp()-make_interval(secs=>$2) WHERE upload_id=$1`, id, ago.Seconds())
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatal("move the end time", err)
	}
	if err = tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
}

// ending reads how a ticket stands in the database itself.
func ending(t *testing.T, f *fixture, id string) (state, event string) {
	t.Helper()
	if err := f.admin.QueryRow(f.ctx, `SELECT u.state,e.kind FROM upload_sessions u JOIN events e ON e.event_id=u.changed_event_id WHERE u.upload_id=$1`, id).Scan(&state, &event); err != nil {
		t.Fatal(err)
	}
	return state, event
}

func TestUploadTicketsExpire(t *testing.T) {
	f := setup(t)
	content := bytes.Repeat([]byte("e"), 2*reclaimPiece)
	digest := secure.Digest(content)

	// Seven days unless the server is configured otherwise, within bounds.
	before := time.Now()
	week, err := f.service.CreateUpload(f.ctx, f.a, "week", custody.CreateUpload{Path: "/week.bin", Size: 1, SHA256: digest})
	if err != nil {
		t.Fatal(err)
	}
	if at := week.Upload.ExpiresAt; at == nil || at.Before(before.Add(custody.DefaultUploadExpiry-time.Minute)) || at.After(time.Now().Add(custody.DefaultUploadExpiry+time.Minute)) || week.Upload.Expired {
		t.Fatalf("default end of a ticket: %v", at)
	}
	for _, expiry := range []time.Duration{time.Minute, 31 * 24 * time.Hour} {
		s := *f.service
		s.UploadExpiry = expiry
		if _, err := s.CreateUpload(f.ctx, f.a, "bounds-"+expiry.String(), custody.CreateUpload{Path: "/bounds.bin", Size: 1, SHA256: digest}); !errors.Is(err, custody.ErrInput) {
			t.Fatalf("a ticket for %v: %v", expiry, err)
		}
	}
	s := *f.service
	s.UploadExpiry = custody.MinUploadExpiry

	// An ended ticket takes nothing more, and its pieces go.
	id := sendSome(t, f, &s, f.a, "late.bin", digest, 2*reclaimPiece, content[:reclaimPiece])
	pieces := piecePaths(t, f, f.a, id)
	expireAgo(t, f, id, time.Second)
	view, err := s.UploadStatus(f.ctx, f.a, id)
	if err != nil || view.State != "aborted" || !view.Expired || view.Offset != reclaimPiece {
		t.Fatalf("status the moment a ticket ends: %+v %v", view, err)
	}
	if state, _ := ending(t, f, id); state != "open" {
		t.Fatal("reading a ticket changed it:", state)
	}
	// Asking again for a piece the server already acknowledged is still
	// answered, so a client that lost the reply learns it was kept.
	part := content[:reclaimPiece]
	if again, err := s.AppendUpload(f.ctx, f.a, id, "late.bin-0", 0, reclaimPiece, secure.Digest(part), bytes.NewReader(part)); err != nil || !again.Replayed {
		t.Fatal("retry of an acknowledged piece", err)
	}
	if _, err = s.AppendUpload(f.ctx, f.a, id, "late-more", reclaimPiece, reclaimPiece, secure.Digest(part), bytes.NewReader(part)); !errors.Is(err, custody.ErrUploadExpired) {
		t.Fatal("an expired ticket took a piece:", err)
	}
	if state, event := ending(t, f, id); state != "aborted" || event != "UploadExpired" {
		t.Fatalf("the refused ticket ended as %s by %s", state, event)
	}
	if n := present(t, pieces); n != 0 {
		t.Fatalf("%d pieces of an expired ticket still on disk", n)
	}
	if view, err = s.UploadStatus(f.ctx, f.a, id); err != nil || view.State != "aborted" || !view.Expired || view.ExpiresAt == nil {
		t.Fatalf("status after it ended: %+v %v", view, err)
	}
	// Asking again after the ending is recorded gets the same answer.
	if _, err = s.AppendUpload(f.ctx, f.a, id, "late-again", reclaimPiece, reclaimPiece, secure.Digest(part), bytes.NewReader(part)); !errors.Is(err, custody.ErrUploadExpired) {
		t.Fatal("a second try got another answer:", err)
	}

	// Every way in refuses alike: a whole file's last step, tus and the
	// check a protocol makes before it accepts bytes.
	full := sendPieces(t, f, &s, f.a, "full.bin", digest, content)
	expireAgo(t, f, full, time.Second)
	if _, err = s.CompleteUpload(f.ctx, f.a, full, "full-complete"); !errors.Is(err, custody.ErrUploadExpired) {
		t.Fatal("an expired ticket was accepted:", err)
	}
	if _, err = s.StatPath(f.ctx, f.a, "/full.bin"); !errors.Is(err, store.ErrNotFound) {
		t.Fatal("an expired ticket published its file:", err)
	}
	for name, try := range map[string]func(string) error{
		"tus": func(id string) error {
			_, err := s.AppendUploadAtCurrentOffset(f.ctx, f.a, id, "tus-late", 0, reclaimPiece, secure.Digest(part), bytes.NewReader(part))
			return err
		},
		"a protocol's check": func(id string) error { _, err := s.WritableUploadStatus(f.ctx, f.a, id); return err },
	} {
		id := sendPieces(t, f, &s, f.a, "late-"+secure.NewID()[:8]+".bin", digest, nil)
		expireAgo(t, f, id, time.Second)
		if err := try(id); !errors.Is(err, custody.ErrUploadExpired) {
			t.Fatalf("%s: %v", name, err)
		}
		if state, event := ending(t, f, id); state != "aborted" || event != "UploadExpired" {
			t.Fatalf("%s: the ticket ended as %s by %s", name, state, event)
		}
	}
	// The sender can still abort an expired ticket itself, and starts over
	// with a new ticket for the same file.
	mine := sendPieces(t, f, &s, f.a, "mine.bin", digest, content[:reclaimPiece])
	expireAgo(t, f, mine, time.Second)
	if _, err = s.AbortUpload(f.ctx, f.a, mine, "abort-mine"); err != nil {
		t.Fatal(err)
	}
	fresh := sendPieces(t, f, &s, f.a, "mine2.bin", digest, content)
	if _, err = s.CompleteUpload(f.ctx, f.a, fresh, "fresh-complete"); err != nil {
		t.Fatal("a new ticket for the same file:", err)
	}
}

// Nobody comes back for an abandoned ticket, so the same account's next
// uploads end it, two at a time and never another account's. A ticket's
// ending needs no access: an account whose access changed since can still
// clear what it left.
func TestAbandonedTicketsEndWithTheAccountsNextUploads(t *testing.T) {
	f := setup(t)
	s := *f.service
	s.UploadExpiry = custody.MinUploadExpiry
	content := bytes.Repeat([]byte("a"), reclaimPiece)
	digest := secure.Digest(content)
	other := restrictedIdentity(t, f, []string{"read", "write", "list"}, "/")
	theirs := sendPieces(t, f, &s, other, "theirs.bin", digest, content)
	ids := []string{}
	for _, name := range []string{"one.bin", "two.bin", "three.bin"} {
		ids = append(ids, sendPieces(t, f, &s, f.a, name, digest, content))
	}
	for i, id := range ids {
		expireAgo(t, f, id, time.Duration(3-i)*time.Minute)
	}
	expireAgo(t, f, theirs, time.Hour)
	next := func(name string) {
		if _, err := s.CreateUpload(f.ctx, f.a, name, custody.CreateUpload{Path: "/" + name, Size: 1, SHA256: digest}); err != nil {
			t.Fatal(err)
		}
	}
	next("first-next.bin")
	for i, want := range []string{"aborted", "aborted", "open"} {
		if state, _ := ending(t, f, ids[i]); state != want {
			t.Fatalf("ticket %d after one new upload: %s", i, state)
		}
	}
	next("second-next.bin")
	if state, event := ending(t, f, ids[2]); state != "aborted" || event != "UploadExpired" {
		t.Fatalf("the third ticket: %s by %s", state, event)
	}
	if n := present(t, piecePaths(t, f, f.a, ids[2])); n != 0 {
		t.Fatal("pieces of an abandoned ticket stay")
	}
	if state, _ := ending(t, f, theirs); state != "open" {
		t.Fatal("another account's uploads ended this ticket:", state)
	}
	// An account whose access was narrowed cannot reopen its old ticket,
	// but it can still clear it.
	tx, err := f.admin.Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(f.ctx)
	if _, err = tx.Exec(f.ctx, `SET LOCAL session_replication_role=replica`); err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(f.ctx, `UPDATE credentials SET authority_revision=authority_revision+1 WHERE tenant_id=$1 AND partner_id=$2 AND token_hash=$3`, other.Tenant, other.Partner, other.TokenHash); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	if _, err = s.UploadStatus(f.ctx, other, theirs); !errors.Is(err, store.ErrUnauthorized) {
		t.Fatal("a ticket from before the access change:", err)
	}
	if _, err = s.CreateUpload(f.ctx, other, "their-next", custody.CreateUpload{Path: "/their-next.bin", Size: 1, SHA256: digest}); err != nil {
		t.Fatal(err)
	}
	if state, event := ending(t, f, theirs); state != "aborted" || event != "UploadExpired" {
		t.Fatalf("the ticket from before the access change: %s by %s", state, event)
	}
}

func TestDatabaseRefusesFalseExpiry(t *testing.T) {
	f := setup(t)
	s := *f.service
	s.UploadExpiry = custody.MinUploadExpiry
	content := bytes.Repeat([]byte("d"), 2*reclaimPiece)
	digest := secure.Digest(content)
	live := sendPieces(t, f, &s, f.a, "live.bin", digest, content[:reclaimPiece])
	late := sendSome(t, f, &s, f.a, "past.bin", digest, 2*reclaimPiece, content[:reclaimPiece])
	expireAgo(t, f, late, 6*time.Minute)
	change := func(id string, next func(*store.UploadSession) (string, *store.UploadChunk)) error {
		tx, err := f.db.Begin(f.ctx, f.a)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Tx.Rollback(f.ctx)
		u, err := tx.Upload(f.ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		n := *u
		n.Revision++
		kind, chunk := next(&n)
		return tx.SaveUpload(f.ctx, u, &n, kind, chunk)
	}
	piece := func(n *store.UploadSession) *store.UploadChunk {
		n.Chunks++
		n.Offset += reclaimPiece
		return &store.UploadChunk{Offset: reclaimPiece, Size: reclaimPiece, SHA256: digest, ObjectID: secure.NewID()}
	}
	for name, c := range map[string]struct {
		id   string
		next func(*store.UploadSession) (string, *store.UploadChunk)
	}{
		"ending a ticket early": {live, func(n *store.UploadSession) (string, *store.UploadChunk) {
			n.State = "aborted"
			return "UploadExpired", nil
		}},
		"expiry without an end": {late, func(n *store.UploadSession) (string, *store.UploadChunk) { return "UploadExpired", piece(n) }},
		"a piece long after the end": {late, func(n *store.UploadSession) (string, *store.UploadChunk) {
			return "UploadCheckpointed", piece(n)
		}},
	} {
		if err := change(c.id, c.next); err == nil {
			t.Fatal("database accepted", name)
		} else {
			sqlState(t, err, "23514")
		}
	}
	// A ticket's end never moves, even in an otherwise exact change: the
	// right event, the next revision and matching counters.
	tx, err := f.db.Begin(f.ctx, f.a)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Tx.Rollback(f.ctx)
	var payload map[string]any
	if err = tx.Tx.QueryRow(f.ctx, `SELECT jsonb_build_object('namespace_root',namespace_root,'storage_id',storage_id,'authority_revision',authority_revision,'target',target,
		'expected_size',expected_size,'expected_sha256',expected_sha256,'committed_offset',committed_offset,'chunk_count',chunk_count,'state','aborted','file_id','','revision',revision+1,
		'expires_at_us',(extract(epoch FROM expires_at+interval '2 hours')*1000000)::bigint) FROM upload_sessions WHERE upload_id=$1`, live).Scan(&payload); err != nil {
		t.Fatal(err)
	}
	event, err := tx.Append(f.ctx, "UploadAborted", live, payload)
	if err != nil {
		t.Fatal(err)
	}
	_, err = tx.Tx.Exec(f.ctx, `UPDATE upload_sessions SET state='aborted',revision=revision+1,changed_event_id=$2,expires_at=expires_at+interval '2 hours' WHERE upload_id=$1`, live, event)
	if err == nil {
		t.Fatal("database moved a ticket's end")
	}
	sqlState(t, err, "23514")
	tx.Tx.Rollback(f.ctx)
	// And no ticket opens without an end.
	if tx, err = f.db.Begin(f.ctx, f.a); err != nil {
		t.Fatal(err)
	}
	defer tx.Tx.Rollback(f.ctx)
	u, err := tx.Upload(f.ctx, live)
	if err != nil {
		t.Fatal(err)
	}
	endless := *u
	endless.ID, endless.Offset, endless.Chunks, endless.Revision, endless.ExpiresAt = secure.NewID(), 0, 0, 1, nil
	if err = tx.SaveUpload(f.ctx, nil, &endless, "UploadSessionCreated", nil); err == nil {
		t.Fatal("database opened a ticket without an end")
	}
	sqlState(t, err, "23514")
}

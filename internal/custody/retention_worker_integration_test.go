//go:build integration

package custody_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/store"
)

// expiring makes the policy expire files after a week, and returns a maker of
// files that arrived eight days ago. Only the database's administrator can
// turn the clock back like that.
func expiring(t *testing.T, f *fixture) func(n int) []string {
	t.Helper()
	week := int64(7 * 24 * 3600)
	if _, err := f.db.SetRetentionPolicy(f.ctx, f.a, "expiring", store.RetentionPolicyCommand{ExpireAfterSeconds: &week}); err != nil {
		t.Fatal(err)
	}
	return func(n int) []string {
		t.Helper()
		var ids []string
		for range n {
			key := secure.NewID()
			file, _, err := f.service.Accept(f.ctx, f.a, key, int64(len(key)), secure.Digest([]byte(key)), strings.NewReader(key))
			if err != nil {
				t.Fatal(err)
			}
			ids = append(ids, file.ID)
		}
		if tag, err := f.admin.Exec(f.ctx, `UPDATE events SET happened_at=happened_at-interval '8 days' WHERE tenant_id=$1 AND partner_id=$2 AND event_id IN (SELECT accepted_event_id FROM files WHERE file_id=ANY($3::uuid[]))`,
			f.a.Tenant, f.a.Partner, ids); err != nil || tag.RowsAffected() != int64(n) {
			t.Fatal("turn the clock back", err)
		}
		return ids
	}
}

func interrupt(t *testing.T, f *fixture, id, reason string) {
	t.Helper()
	if d, err := f.db.StartFileDeletion(f.ctx, f.a, "began-"+id, id, reason); err != nil || d.Deletion.State != "removing" || !objectPresent(t, f, id) {
		t.Fatal("the first half of a deletion", err)
	}
}

// TestTheRetentionWorkerDeletesWhatIsDue: one pass deletes more than a
// sweep's page, finishes a deletion that somebody began before the server
// died, although the policy says nothing about that file, and leaves the
// young, the held and the used file alone. Two workers get along.
func TestTheRetentionWorkerDeletesWhatIsDue(t *testing.T) {
	f := setup(t)
	aged := expiring(t, f)
	due := aged(15)
	held, begun := aged(1)[0], aged(1)[0]
	if _, err := f.db.PlaceLegalHold(f.ctx, f.a, "held", held, "CASE-1"); err != nil {
		t.Fatal(err)
	}
	interrupt(t, f, begun, "retention_expired")
	content := []byte("began by hand")
	young, _, err := f.service.Accept(f.ctx, f.a, "young", int64(len(content)), secure.Digest(content), bytes.NewReader(content))
	if err != nil {
		t.Fatal(err)
	}
	byHand, _, err := f.service.Accept(f.ctx, f.a, "by-hand", int64(len(content)), secure.Digest(content), bytes.NewReader(content))
	if err != nil {
		t.Fatal(err)
	}
	interrupt(t, f, byHand.ID, "operator")

	type outcome struct {
		r   *custody.SweepResult
		err error
	}
	results := make(chan outcome, 2)
	for range 2 {
		go func() {
			w := &custody.RetentionWorker{Service: f.service, Scope: f.a, Page: 6}
			r, err := w.Once(f.ctx)
			results <- outcome{r, err}
		}()
	}
	gone := map[string]bool{}
	for range 2 {
		o := <-results
		if o.err != nil || len(o.r.Skipped) != 0 {
			t.Fatal(len(o.r.Deleted), o.r.Skipped, o.err)
		}
		for _, id := range o.r.Deleted {
			gone[id] = true
		}
	}
	if len(gone) != 17 || !gone[begun] || !gone[byHand.ID] || gone[held] || gone[young.ID] {
		t.Fatal("deleted", len(gone), gone[begun], gone[byHand.ID], gone[held], gone[young.ID])
	}
	for _, id := range append(due, begun, byHand.ID) {
		if objectPresent(t, f, id) {
			t.Fatal("its bytes are still there")
		}
	}
	if !objectPresent(t, f, held) || !objectPresent(t, f, young.ID) {
		t.Fatal("a file that has to stay went")
	}
	report, err := f.service.Reconcile(f.ctx, f.a)
	if err != nil || !report.Consistent || report.Counts["deleted"] != 17 {
		t.Fatal(report, err)
	}
	var events int
	if err = f.admin.QueryRow(f.ctx, `SELECT count(*) FROM events WHERE tenant_id=$1 AND kind='FileBytesDeleted'`, f.a.Tenant).Scan(&events); err != nil || events != 17 {
		t.Fatal("each file is deleted once on record", events, err)
	}
	if again, err := (&custody.RetentionWorker{Service: f.service, Scope: f.a}).Once(f.ctx); err != nil || len(again.Deleted)+len(again.Skipped) != 0 {
		t.Fatal("a second pass", again, err)
	}
}

// TestAFileThatWillNotGoKeepsNoOther: the disk refuses to delete one file.
// The others go, the trouble is reported, and once the disk is well the next
// pass finishes that file too.
func TestAFileThatWillNotGoKeepsNoOther(t *testing.T) {
	f := setup(t)
	ids := expiring(t, f)(4)
	// A directory with something in it cannot be unlinked, whoever asks.
	object := filepath.Join(f.root, custody.Name(f.a.Tenant, f.a.Partner, ids[0]))
	if err := errors.Join(os.Rename(object, object+".away"), os.Mkdir(object, 0o700), os.WriteFile(filepath.Join(object, "x"), nil, 0o600)); err != nil {
		t.Fatal(err)
	}
	w := &custody.RetentionWorker{Service: f.service, Scope: f.a}
	r, err := w.Once(f.ctx)
	if err == nil || !strings.Contains(err.Error(), ids[0]) || len(r.Deleted) != 3 || slices.Contains(r.Deleted, ids[0]) {
		t.Fatal(r, err)
	}
	if err = errors.Join(os.RemoveAll(object), os.Rename(object+".away", object)); err != nil {
		t.Fatal(err)
	}
	if r, err = w.Once(f.ctx); err != nil || !slices.Equal(r.Deleted, ids[:1]) || objectPresent(t, f, ids[0]) {
		t.Fatal("after the repair", r, err)
	}
}

// TestTheRetentionWorkerKeepsGoing: it looks again after a while, reports
// only passes that did something, and ends when it is told to or when its
// account may not delete any more.
func TestTheRetentionWorkerKeepsGoing(t *testing.T) {
	f := setup(t)
	aged := expiring(t, f)
	hash := secure.Digest([]byte(secure.NewID()))
	account := secure.NewID()
	create := store.AccountCommand{Operation: "create", ID: account, CredentialHash: hash, Policy: &store.AccountPolicy{Label: "cleaner", Root: "/", Permissions: []string{"admin", "manage_paths"}}}
	if _, err := f.db.ChangeAccount(f.ctx, f.a, "cleaner", create); err != nil {
		t.Fatal(err)
	}
	cleaner := store.Scope{Tenant: f.a.Tenant, Partner: f.a.Partner, TokenHash: hash}
	passes := make(chan *custody.SweepResult, 10)
	run := func(ctx context.Context) chan error {
		ended := make(chan error, 1)
		go func() {
			w := &custody.RetentionWorker{Service: f.service, Scope: cleaner}
			ended <- w.Run(ctx, 50*time.Millisecond, func(r *custody.SweepResult) { passes <- r }, func(err error) { ended <- fmt.Errorf("a pass failed: %w", err) })
		}()
		return ended
	}
	ctx, stop := context.WithCancel(f.ctx)
	ended := run(ctx)
	for range 2 {
		want := aged(2)
		var got []string
		for len(got) < 2 {
			select {
			case r := <-passes:
				got = append(got, r.Deleted...)
			case err := <-ended:
				t.Fatal(err)
			case <-time.After(20 * time.Second):
				t.Fatal("nothing was deleted")
			}
		}
		slices.Sort(want)
		slices.Sort(got)
		if !slices.Equal(got, want) {
			t.Fatal(got, want)
		}
	}
	stop()
	if err := <-ended; err != nil {
		t.Fatal("told to stop", err)
	}
	ended = run(f.ctx)
	if _, err := f.db.ChangeAccount(f.ctx, f.a, "cleaner-gone", store.AccountCommand{Operation: "revoke", ID: account, ExpectedRevision: 1}); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-ended:
		if !errors.Is(err, store.ErrUnauthorized) && !errors.Is(err, store.ErrForbidden) || strings.Contains(err.Error(), "a pass failed") {
			t.Fatal("it should end, not try again:", err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("a worker without rights goes on")
	}
}

// TestTheSweepFindsWhatIsDueAmongManyFiles: with 30,000 old files, most of
// them in a folder or deleted long ago, the search still finds the few that
// are due, wherever they are, long before PostgreSQL's time limit. Asking
// about every old file made it fail from some 20,000 files on, and nothing
// ever expired.
func TestTheSweepFindsWhatIsDueAmongManyFiles(t *testing.T) {
	f := setup(t)
	expiring(t, f)
	tx, err := f.admin.Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(f.ctx)
	const many = 30_000
	for _, q := range []string{
		// Only the administrator can skip the rules that make such rows one by one.
		`SET LOCAL session_replication_role=replica`,
		`CREATE TEMP TABLE made ON COMMIT DROP AS SELECT i,gen_random_uuid() AS file,gen_random_uuid() AS event,c.* FROM generate_series(1,30000) i,(SELECT tenant_id AS t,partner_id AS p,actor_id AS a FROM credentials WHERE tenant_id=$1 AND partner_id=$2 LIMIT 1) c`,
		`INSERT INTO events(tenant_id,partner_id,event_id,actor_id,kind,resource_id,payload,happened_at) SELECT t,p,event,a,'FileAccepted',file,'{}',clock_timestamp()-interval '30 days'+i*interval '1 second' FROM made`,
		`INSERT INTO files(tenant_id,partner_id,file_id,size_bytes,sha256,policy,accepted_event_id) SELECT t,p,file,1,repeat('a',64),'integrity-only-v1',event FROM made`,
		// The first two, one in the middle and the last are due.
		`DELETE FROM made WHERE i IN (1,2,14000,30000)`,
		`INSERT INTO namespace_entries(tenant_id,partner_id,entry_id,path,parent_path,owner_actor_id,kind,mode,revision,changed_event_id,deleted,modified_at,file_id) SELECT t,p,gen_random_uuid(),'/'||i,'/',a,'file',416,1,event,false,now(),file FROM made WHERE i%3>0`,
		`INSERT INTO namespace_sizes(tenant_id,partner_id,active) SELECT t,p,count(*) FROM made WHERE i%3>0 GROUP BY t,p`,
		`INSERT INTO file_deletions(tenant_id,partner_id,file_id,reason,objects,state,actor_id,requested_event_id,completed_event_id) SELECT t,p,file,'operator','[{}]','deleted',a,event,event FROM made WHERE i%3=0`,
	} {
		args := []any{f.a.Tenant, f.a.Partner}
		if !strings.Contains(q, "$1") {
			args = nil
		}
		if _, err = tx.Exec(f.ctx, q, args...); err != nil {
			t.Fatal(q[:40], err)
		}
	}
	if err = tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	began := time.Now()
	ids, err := f.db.ExpiredFiles(f.ctx, f.a, 100)
	if err != nil || len(ids) != 4 {
		t.Fatal(len(ids), "of 4 found after", time.Since(began), err)
	}
	var order []int
	if err = f.admin.QueryRow(f.ctx, `SELECT array_agg(rank ORDER BY o) FROM unnest($3::uuid[]) WITH ORDINALITY u(id,o),LATERAL (SELECT count(*)::int AS rank FROM events e WHERE e.tenant_id=$1 AND e.partner_id=$2 AND e.kind='FileAccepted' AND e.happened_at<=(SELECT happened_at FROM events x WHERE x.tenant_id=$1 AND x.partner_id=$2 AND x.kind='FileAccepted' AND x.resource_id=u.id)) r`, f.a.Tenant, f.a.Partner, ids).Scan(&order); err != nil || !slices.Equal(order, []int{1, 2, 14000, many}) {
		t.Fatal("not the oldest first", order, err)
	}
	if ids, err = f.db.ExpiredFiles(f.ctx, f.a, 1); err != nil || len(ids) != 1 {
		t.Fatal("no more than asked for", len(ids), err)
	}
	t.Log("searched", many, "files in", time.Since(began).Round(time.Millisecond))
}

//go:build integration

package custody_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/store"
)

// record puts n files with the same bytes into the store and, as the database
// administrator, their records beside them: quicker than uploading each.
func record(t *testing.T, f *fixture, n int, content []byte) (ids []string) {
	t.Helper()
	tx, err := f.admin.Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(f.ctx)
	if _, err = tx.Exec(f.ctx, `SET LOCAL session_replication_role=replica`); err != nil {
		t.Fatal(err)
	}
	for range n {
		id := secure.NewID()
		if err = os.WriteFile(filepath.Join(f.root, custody.Name(f.a.Tenant, f.a.Partner, id)), content, 0400); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	if _, err = tx.Exec(f.ctx, `WITH e AS (INSERT INTO events(tenant_id,partner_id,event_id,actor_id,kind,resource_id,payload)
			SELECT $1,$2,gen_random_uuid(),(SELECT actor_id FROM credentials WHERE tenant_id=$1 AND partner_id=$2 LIMIT 1),'FileAccepted',i,'{}' FROM unnest($3::uuid[]) i RETURNING event_id,resource_id)
		INSERT INTO files(tenant_id,partner_id,file_id,size_bytes,sha256,policy,accepted_event_id) SELECT $1,$2,resource_id,$4,$5,'integrity-only-v1',event_id FROM e`,
		f.a.Tenant, f.a.Partner, ids, len(content), secure.Digest(content)); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	return ids
}

// TestAStorageCheckNamesWhatIsWrongFirst: with hundreds of good objects, the
// 200 it names must include the few that are not.
func TestAStorageCheckNamesWhatIsWrongFirst(t *testing.T) {
	f := setup(t)
	wrong := map[string]string{}
	path := func(id string) string { return filepath.Join(f.root, custody.Name(f.a.Tenant, f.a.Partner, id)) }
	for i, id := range record(t, f, 230, []byte("good bytes")) {
		file := &store.File{ID: id}
		switch i % 100 {
		case 7:
			if err := os.Remove(path(file.ID)); err != nil {
				t.Fatal(err)
			}
			wrong[file.ID] = "missing_bytes"
		case 8:
			if err := errors.Join(os.Chmod(path(file.ID), 0600), os.WriteFile(path(file.ID), []byte("evil bytes"), 0600)); err != nil {
				t.Fatal(err)
			}
			wrong[file.ID] = "integrity_mismatch"
		case 9:
			if err := errors.Join(os.Chmod(path(file.ID), 0600), os.WriteFile(path(file.ID), []byte("short"), 0600)); err != nil {
				t.Fatal(err)
			}
			wrong[file.ID] = "integrity_mismatch"
		}
	}
	report, err := f.service.Reconcile(f.ctx, f.a)
	if err != nil || report.Consistent || !report.Truncated || len(report.Entries) != 200 || report.Counts["verified"] != 230-len(wrong) {
		t.Fatal(report, err)
	}
	for i, entry := range report.Entries {
		if state, known := wrong[entry.Reference]; known != (i < len(wrong)) || known && state != entry.State {
			t.Fatalf("entry %d of the report is %+v, want the %d problems first", i, entry, len(wrong))
		}
	}
}

// TestStorageChecksReachEveryObjectInTheEnd: the hashing budget covers one
// object in three, and each check begins somewhere else.
func TestStorageChecksReachEveryObjectInTheEnd(t *testing.T) {
	f := setup(t)
	files := map[string]bool{}
	for range 3 {
		files[accept(t, f, secure.NewID(), []byte("ten bytes!")).ID] = true
	}
	f.service.ReconcileMaxBytes = 10
	for range 60 { // each has a chance of one in three every time
		report, err := f.service.Reconcile(f.ctx, f.a)
		if err != nil || !(report.Counts["verified"] == 1 && report.Counts["not_checked_budget"] == 2) {
			t.Fatal(report, err)
		}
		for _, entry := range report.Entries {
			if entry.State == "verified" {
				delete(files, entry.Reference)
			}
		}
		if len(files) == 0 {
			return
		}
	}
	t.Fatal("never verified in 60 checks:", len(files))
}

// TestAStorageCheckKnowsATransferThatWaits: what a partner sent before its
// line broke is no unknown object, and its short note is nobody's.
func TestAStorageCheckKnowsATransferThatWaits(t *testing.T) {
	f := setup(t)
	id := secure.NewID()
	name := filepath.Join(f.root, custody.Name(f.a.Tenant, f.a.Partner, id))
	for suffix, content := range map[string]string{".oftp-restart": "half a file", ".oftp-restart-synced": "11", ".pesit-restart": "half", ".pesit-restart-synced": "1 4 1"} {
		if err := os.WriteFile(name+suffix, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	report, err := f.service.Reconcile(f.ctx, f.a)
	if err != nil || !report.Consistent || len(report.Counts) != 1 || report.Counts["awaiting_restart"] != 2 || report.Entries[0].Reference != id {
		t.Fatal(report, err)
	}
	if _, err = f.service.Disk.Recount(f.ctx); err != nil {
		t.Fatal(err)
	}
	if size, objects, err := f.service.Disk.Usage(); err != nil || size != int64(len("half a file")+len("half")) || objects != 2 {
		t.Fatal(size, objects, err)
	}
}

// TestAStoreHoldsMoreThanTenThousandObjects: there was a ceiling of 10,000
// for the whole server, at which it refused everybody's files and could not
// check its storage either.
func TestAStoreHoldsMoreThanTenThousandObjects(t *testing.T) {
	f := setup(t)
	mine := accept(t, f, "first", []byte("among many"))
	long := time.Now().Add(-10 * time.Minute)
	fill := func(tenant, partner string, n int) {
		t.Helper()
		for range n {
			name := filepath.Join(f.root, custody.Name(tenant, partner, secure.NewID()))
			if err := errors.Join(os.WriteFile(name, nil, 0400), os.Chtimes(name, long, long)); err != nil {
				t.Fatal(err)
			}
		}
	}
	fill(f.b.Tenant, f.b.Partner, 10_050)
	if _, err := f.service.Disk.Recount(f.ctx); err != nil {
		t.Fatal(err)
	}
	if _, objects, err := f.service.Disk.Usage(); err != nil || objects != 10_051 {
		t.Fatal(objects, err)
	}
	accept(t, f, "second", []byte("beyond the old ceiling"))
	report, err := f.service.Reconcile(f.ctx, f.a)
	if err != nil || !report.Consistent || report.Counts["verified"] != 2 || len(report.Counts) != 1 {
		t.Fatal(report, err)
	}
	report, err = f.service.Reconcile(f.ctx, f.b)
	if err != nil || report.Counts["unreferenced_bytes"] != 10_050 || !report.Truncated || len(report.Entries) != 200 {
		t.Fatal("ten thousand strays:", report.Counts, err)
	}
	_, data, err := f.service.Download(f.ctx, f.a, mine.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer data.Close()
	got := new(bytes.Buffer)
	if _, err = got.ReadFrom(data); err != nil || !strings.HasPrefix(got.String(), "among") {
		t.Fatal(got, err)
	}
}

// TestAStorageCheckIsNotFooledByWorkInProgress checks the storage again and
// again while files arrive whole and in pieces, are deleted, and the store is
// recounted. Nothing is ever wrong, so no check may say so. A deletion on its
// way counts as unfinished business, since one that got stuck needs a person.
func TestAStorageCheckIsNotFooledByWorkInProgress(t *testing.T) {
	f := setup(t)
	f.service.MaxStored = 1 << 40
	stop := make(chan struct{})
	var workers sync.WaitGroup
	work := func(name string, step func(i int) error) {
		workers.Go(func() {
			for i := 0; ; i++ {
				select {
				case <-stop:
					return
				default:
				}
				if err := step(i); err != nil {
					t.Error(name, err)
					return
				}
			}
		})
	}
	small, large := []byte("a small file"), bytes.Repeat([]byte("large "), 60_000) // one in memory, one reserved on the disk
	for name, data := range map[string][]byte{"small": small, "large": large} {
		work(name, func(i int) error {
			file, _, err := f.service.Accept(f.ctx, f.a, fmt.Sprintf("%s-%d", name, i), int64(len(data)), secure.Digest(data), io.MultiReader(bytes.NewReader(data)))
			if err == nil && i%2 == 0 {
				_, err = f.service.DeleteFile(f.ctx, f.a, fmt.Sprintf("delete-%s-%d", name, i), file.ID, "operator")
			}
			return err
		})
	}
	work("pieces", func(i int) error {
		size, half := int64(len(large)), int64(len(large))/2
		made, err := f.service.CreateUpload(f.ctx, f.a, fmt.Sprintf("ticket-%d", i), custody.CreateUpload{Path: fmt.Sprintf("/pieces-%d", i), Size: size, SHA256: secure.Digest(large)})
		if err != nil {
			return err
		}
		for at := int64(0); at < size; at += half {
			piece := large[at:min(size, at+half)]
			if _, err = f.service.AppendUpload(f.ctx, f.a, made.Upload.ID, fmt.Sprintf("piece-%d-%d", i, at), at, int64(len(piece)), secure.Digest(piece), bytes.NewReader(piece)); err != nil {
				return err
			}
		}
		_, err = f.service.CompleteUpload(f.ctx, f.a, made.Upload.ID, fmt.Sprintf("complete-%d", i))
		return err
	})
	work("recounts", func(int) error { _, err := f.service.Disk.Recount(f.ctx); return err })
	alarming := func(e custody.ReconciliationEntry) bool {
		return !strings.HasPrefix(e.State, "verified") && !slices.Contains([]string{"deleted", "deletion_pending", "reclaim_pending", "receiving", "not_recorded_yet"}, e.State)
	}
	seen := map[string]int{}
	for range 25 {
		report, err := f.service.Reconcile(f.ctx, f.a)
		if err != nil {
			t.Error(err)
			break
		}
		for state, n := range report.Counts {
			seen[state] += n
		}
		if !report.Consistent && (report.Counts["deletion_pending"] == 0 || slices.ContainsFunc(report.Entries, alarming)) {
			t.Error("a false alarm:", report.Counts, report.Entries[0])
			break
		}
	}
	close(stop)
	workers.Wait()
	if t.Failed() {
		return
	}
	if seen["verified"] == 0 || seen["deleted"] == 0 {
		t.Fatal("the checks saw too little:", seen)
	}
	report, err := f.service.Reconcile(f.ctx, f.a)
	if err != nil || !report.Consistent {
		t.Fatal(report, err)
	}
	really := func() (size, objects int64) {
		t.Helper()
		for _, e := range payloadEntries(t, f.root) {
			info, err := e.Info()
			if err != nil {
				t.Fatal(err)
			}
			size, objects = size+info.Size(), objects+1
		}
		return size, objects
	}
	b, o := really()
	size, objects, err := f.service.Disk.Usage()
	if err != nil || size < b || objects < o {
		t.Fatalf("the tally ended low: %d bytes in %d objects, really %d in %d: %v", size, objects, b, o, err)
	}
	if _, err = f.service.Disk.Recount(f.ctx); err != nil {
		t.Fatal(err)
	}
	if exactSize, exactObjects, err := f.service.Disk.Usage(); err != nil || exactSize != b || exactObjects != o {
		t.Fatalf("a recount in peace says %d bytes in %d objects, really %d in %d: %v", exactSize, exactObjects, b, o, err)
	}
	t.Logf("before the last recount the tally was %d objects and %d bytes high, of %d and %d", objects-o, size-b, o, b)
	t.Log("25 checks during uploads and deletions:", seen)
}

// TestAStorageCheckSaysWhenItNeedsMoreTime: half a check would look like a
// whole one, so one that runs out of time reports nothing and says what to do.
func TestAStorageCheckSaysWhenItNeedsMoreTime(t *testing.T) {
	f := setup(t)
	accept(t, f, "timed", []byte("a file"))
	f.service.ReconcileTimeout = time.Nanosecond
	if report, err := f.service.Reconcile(f.ctx, f.a); report != nil || !errors.Is(err, custody.ErrCheckTooLong) {
		t.Fatal(report, err)
	}
	gone, cancel := context.WithCancel(f.ctx)
	cancel()
	if _, err := f.service.Reconcile(gone, f.a); err == nil || errors.Is(err, custody.ErrCheckTooLong) {
		t.Fatal("somebody who left was told to wait longer:", err)
	}
	f.service.ReconcileTimeout = 0
	if report, err := f.service.Reconcile(f.ctx, f.a); err != nil || !report.Consistent {
		t.Fatal(report, err)
	}
}

// TestAStorageCheckReadsForPartOfItsTimeOnly: tiny files fit any budget in
// bytes. What there was no time to read is said to be unread, and what was
// listed slowly before leaves the time for reading alone.
func TestAStorageCheckReadsForPartOfItsTimeOnly(t *testing.T) {
	f := setup(t)
	record(t, f, 3000, []byte("tiny"))
	f.service.ReconcileTimeout = 100 * time.Millisecond // 20 of them for reading
	for {
		report, err := f.service.Reconcile(f.ctx, f.a)
		if errors.Is(err, custody.ErrCheckTooLong) {
			f.service.ReconcileTimeout *= 2 // a busy machine
			continue
		}
		if err != nil || report.Counts["verified"] == 0 || report.Counts["verified"]+report.Counts["not_checked_budget"] != 3000 {
			t.Fatal(report, err)
		}
		if report.Counts["not_checked_budget"] == 0 && f.service.ReconcileTimeout < 10*time.Second {
			t.Fatalf("read all of them in a fifth of %s", f.service.ReconcileTimeout)
		}
		return
	}
}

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
	"sync"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
)

// TestUploadsOfDifferentTenantsDoNotTakeTurns holds the lock that used to
// admit one stored file at a time, for the whole server. Every way of storing
// a file must work beside it.
func TestUploadsOfDifferentTenantsDoNotTakeTurns(t *testing.T) {
	f := setup(t)
	unlock, err := f.db.CustodyLock(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	ctx, cancel := context.WithTimeout(f.ctx, 30*time.Second)
	defer cancel()
	small, large := []byte("small"), bytes.Repeat([]byte("large "), 60_000)
	for name, data := range map[string][]byte{"in memory": small, "on the disk": large} {
		if _, _, err = f.service.Accept(ctx, f.a, secure.NewID(), int64(len(data)), secure.Digest(data), io.MultiReader(bytes.NewReader(data))); err != nil {
			t.Fatal(name, err)
		}
	}
	if _, _, err = f.service.AcceptAt(ctx, f.b, "by-path", int64(len(small)), secure.Digest(small), bytes.NewReader(small), custody.UploadTarget{Path: "/by-path"}); err != nil {
		t.Fatal("by path", err)
	}
	ticket, err := f.service.CreateUpload(ctx, f.a, "ticket", custody.CreateUpload{Path: "/in-pieces", Size: int64(len(large)), SHA256: secure.Digest(large)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.service.AppendUpload(ctx, f.a, ticket.Upload.ID, "piece", 0, int64(len(large)), secure.Digest(large), bytes.NewReader(large)); err != nil {
		t.Fatal("a piece", err)
	}
	if _, err = f.service.CompleteUpload(ctx, f.a, ticket.Upload.ID, "complete"); err != nil {
		t.Fatal("completing", err)
	}
	w, err := f.service.OpenRevisionWriter(ctx, f.c, "/by-protocol", custody.WriteOptions{Create: true, Truncate: true})
	if err != nil {
		t.Fatal("a protocol", err)
	}
	if _, err = w.WriteAt(small, 0); err != nil {
		t.Fatal(err)
	}
	if err = w.Close(); err != nil {
		t.Fatal("a protocol", err)
	}
	if size, _, err := f.service.ReceiveObject(ctx, custody.Name(f.a.Tenant, f.a.Partner, secure.NewID()), 100, func(w io.Writer) error { _, err := w.Write(small); return err }); err != nil || size != 5 {
		t.Fatal("something generated", size, err)
	}
	if report, err := f.service.Reconcile(ctx, f.a); err != nil || !report.Consistent || report.Counts["not_recorded_yet"] != 1 {
		t.Fatal("a storage check", report, err)
	}
}

// TestUploadsAtOnceNeverExceedTheQuota: room for ten files is given to ten
// of forty uploads that ask at the same moment.
func TestUploadsAtOnceNeverExceedTheQuota(t *testing.T) {
	f := setup(t)
	data := bytes.Repeat([]byte("q"), 1000)
	f.service.MaxFile, f.service.MaxStored = 1000, 10_000
	var asking sync.WaitGroup
	var mu sync.Mutex
	stored := 0
	for i := range 40 {
		asking.Go(func() {
			_, _, err := f.service.Accept(f.ctx, f.a, fmt.Sprintf("at-once-%d", i), 1000, secure.Digest(data), bytes.NewReader(data))
			mu.Lock()
			defer mu.Unlock()
			if err == nil {
				stored++
			} else if !errors.Is(err, custody.ErrCapacity) {
				t.Error(err)
			}
		})
	}
	asking.Wait()
	if stored != 10 || count(t, f, "files") != 10 || len(payloadEntries(t, f.root)) != 10 {
		t.Fatal(stored, "of 40 uploads were stored in room for ten")
	}
}

// TestStorageWithoutFileLocksStillTakesTurns: there is no tally there, so
// only storing one file at a time keeps the quota.
func TestStorageWithoutFileLocksStillTakesTurns(t *testing.T) {
	f := setup(t)
	f.service.Disk.ForgetFileLocks()
	release, err := f.db.CustodyLock(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	unlock := sync.OnceFunc(release)
	defer unlock()
	result := make(chan error, 1)
	go func() {
		_, _, err := f.service.Accept(f.ctx, f.a, "in-turn", 5, secure.Digest([]byte("mine!")), bytes.NewReader([]byte("mine!")))
		result <- err
	}()
	select {
	case err = <-result:
		t.Fatal("an upload did not wait for its turn:", err)
	case <-time.After(500 * time.Millisecond):
	}
	unlock()
	if err = <-result; err != nil {
		t.Fatal(err)
	}
	if line, err := os.ReadFile(filepath.Join(f.root, custody.UsageName)); err == nil && len(line) != 0 {
		t.Fatal("a tally was kept without file locks")
	}
}

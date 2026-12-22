//go:build integration

package custody_test

import (
	"bytes"
	"errors"
	"fmt"
	"sync"
	"testing"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/jackc/pgx/v5/pgconn"
)

// TestAFolderTreeKnowsItsSize: the number follows what happens to the tree,
// at once, and nothing else can change it. Every other custody test checks
// its partners' numbers when it ends.
func TestAFolderTreeKnowsItsSize(t *testing.T) {
	f := setup(t)
	size := func() (n int64) {
		t.Helper()
		if err := f.admin.QueryRow(f.ctx, `SELECT coalesce((SELECT active FROM namespace_sizes WHERE (tenant_id,partner_id)=($1,$2)),0)`, f.a.Tenant, f.a.Partner).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	put := func(path string) error {
		_, _, err := f.service.AcceptAt(f.ctx, f.a, secure.NewID(), 4, secure.Digest([]byte("size")), bytes.NewReader([]byte("size")), custody.UploadTarget{Path: path})
		return err
	}
	do := func(command store.PathCommand) {
		t.Helper()
		if command.Operation != "mkdir" {
			entry, err := f.service.StatPath(f.ctx, f.a, command.Path)
			if err != nil {
				t.Fatal(err)
			}
			command.ExpectedRevision = &entry.Revision
		}
		if _, err := f.service.PathCommand(f.ctx, f.a, secure.NewID(), command); err != nil {
			t.Fatal(command.Operation, err)
		}
	}
	want := func(n int64, after string) {
		t.Helper()
		if got := size(); got != n {
			t.Fatalf("after %s the tree says %d entries, want %d", after, got, n)
		}
		if wrong := wrongSizes(t, f.admin, f.a.Tenant); len(wrong) != 0 {
			t.Fatal("after", after, wrong)
		}
	}
	want(0, "nothing")
	do(store.PathCommand{Operation: "mkdir", Path: "/in"})
	for i := range 3 {
		if err := put(fmt.Sprintf("/in/%d.txt", i)); err != nil {
			t.Fatal(err)
		}
	}
	want(4, "a folder and three files")
	do(store.PathCommand{Operation: "rename", Path: "/in/0.txt", Target: "/in/moved.txt"})
	want(4, "a rename")
	do(store.PathCommand{Operation: "remove", Path: "/in/1.txt"})
	want(3, "a removal")
	if err := put("/in/1.txt"); err != nil {
		t.Fatal(err)
	}
	want(4, "the same name again")

	// Room for exactly two more, asked for by ten at once.
	f.service.NamespaceMaxEntries = 6
	var asking sync.WaitGroup
	var mu sync.Mutex
	stored := 0
	for i := range 10 {
		asking.Go(func() {
			err := put(fmt.Sprintf("/at-once-%d", i))
			mu.Lock()
			defer mu.Unlock()
			if err == nil {
				stored++
			} else if !errors.Is(err, store.ErrLimit) {
				t.Error(err)
			}
		})
	}
	asking.Wait()
	if stored != 2 {
		t.Error(stored, "files were stored in room for two")
	}
	want(6, "ten at once")

	x, err := f.db.Begin(f.ctx, f.a)
	if err != nil {
		t.Fatal(err)
	}
	defer x.Tx.Rollback(f.ctx)
	_, err = x.Tx.Exec(f.ctx, `UPDATE namespace_sizes SET active=0`)
	var pg *pgconn.PgError
	if !errors.As(err, &pg) || pg.Code != "42501" {
		t.Error("the server's role wrote the number itself", err)
	}
}

// TestALargeTreeIsNotCounted: whether one more entry fits is answered from
// the number alone. Here it says a million, whatever the tree holds.
func TestALargeTreeIsNotCounted(t *testing.T) {
	f := setup(t)
	if _, err := f.service.PathCommand(f.ctx, f.a, "mk", store.PathCommand{Operation: "mkdir", Path: "/in"}); err != nil {
		t.Fatal(err)
	}
	set := func(n int64) {
		t.Helper()
		for _, sql := range []string{`ALTER TABLE namespace_sizes DISABLE TRIGGER USER`, fmt.Sprintf(`UPDATE namespace_sizes SET active=%d WHERE (tenant_id,partner_id)=('%s','%s')`, n, f.a.Tenant, f.a.Partner), `ALTER TABLE namespace_sizes ENABLE TRIGGER USER`} {
			if _, err := f.admin.Exec(f.ctx, sql); err != nil {
				t.Fatal(err)
			}
		}
	}
	set(store.DefaultNamespaceEntries - 1)
	put := func(path string) error {
		_, _, err := f.service.AcceptAt(f.ctx, f.a, secure.NewID(), 4, secure.Digest([]byte("size")), bytes.NewReader([]byte("size")), custody.UploadTarget{Path: path})
		return err
	}
	if err := put("/in/last.txt"); err != nil {
		t.Fatal("the millionth entry", err)
	}
	if err := put("/in/one-too-many.txt"); !errors.Is(err, store.ErrLimit) {
		t.Fatal("one entry more than a million", err)
	}
	set(2)
}

//go:build integration && (linux || darwin)

package main

import (
	"bytes"
	"context"
	"errors"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/delivery"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// TestRestoredDatabaseRefusesDeliveriesUntilRestoreHold backs up a clean
// installation with a queued delivery (stock pg_dump and a copy of its
// custody folder that keeps modes), restores it with stock pg_restore into
// a new database. The runtime first refuses to start there (the restored
// database lets every role create temporary tables again) until init runs;
// init does not acknowledge the restore, so work without the restore step
// is refused by the delivery guard (restore_not_acknowledged), for the
// restored delivery and for one approved after the restore, and the
// task-owned stock OpenSSH receiver gets nothing. restore-hold holds both,
// reports the database as restored and acknowledges it; once their owner
// releases one, it is delivered.
func TestRestoredDatabaseRefusesDeliveriesUntilRestoreHold(t *testing.T) {
	ctx := context.Background()
	adminRef, runtimeRef := os.Getenv("FREIGHTCTL_TEST_ADMIN_FILE"), os.Getenv("FREIGHTCTL_TEST_RUNTIME_FILE")
	if adminRef == "" || runtimeRef == "" {
		t.Fatal("real PostgreSQL references are required")
	}
	const container = "freightctl-postgres-v1"
	dir := privateCLIDirectory(t)
	in := cleanExitInstallation(t, ctx, adminRef, runtimeRef, dir, "backed-up")
	key, keyPub := filepath.Join(dir, "client"), filepath.Join(dir, "client.pub")
	if err := secure.GenerateSSHHostIdentity(key, keyPub); err != nil {
		t.Fatal(err)
	}
	receiver := startStockSFTPReceiver(t, ctx, keyPub)
	data := []byte("account;amount\n0001;10.00\n")
	file, _, err := in.custody.Accept(ctx, in.scope, "restore-ack-source", int64(len(data)), secure.Digest(data), bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	request := delivery.Request{FileID: file.ID, Address: receiver.address, User: receiver.user, Directory: receiver.inbox,
		HostPublicFile: receiver.hostPublic, KeyFile: key, KeyPublicFile: keyPub}
	queue := func(engine *delivery.Service, name string) *store.Delivery {
		t.Helper()
		r := request
		r.Filename = name
		created, err := engine.Create(ctx, in.scope, "restore-ack-"+name, r)
		if err != nil {
			t.Fatal(name, err)
		}
		approved, err := engine.Command(ctx, in.scope, created.Delivery.ID, "restore-ack-approve-"+name, "approve", created.Delivery.DefinitionHash, created.Delivery.Revision)
		if err != nil {
			t.Fatal(name, err)
		}
		return approved.Delivery
	}
	backedUp := queue(&delivery.Service{Custody: in.custody}, "queued.csv")

	// The backup: stock pg_dump and a mode-keeping copy of custody.
	read := func(ref string) *url.URL {
		t.Helper()
		secret, err := secure.ReadSecret(ref, 4096)
		if err != nil {
			t.Fatal(err)
		}
		defer secret.Close()
		u, err := url.Parse(string(secret.Bytes))
		if err != nil {
			t.Fatal("invalid database reference")
		}
		return u
	}
	source := strings.TrimPrefix(read(in.adminDSN).Path, "/")
	dump := filepath.Join(dir, "backup.dump")
	out, err := os.OpenFile(dump, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	backup := exec.CommandContext(ctx, "docker", "exec", container, "pg_dump", "-U", "postgres", "-Fc", "-d", source)
	backup.Stdout = out
	if err = backup.Run(); err != nil {
		t.Fatal("stock pg_dump", err)
	}
	out.Close()
	custodyCopy := filepath.Join(t.TempDir(), "custody")
	if output, err := exec.CommandContext(ctx, "cp", "-Rp", in.storage, custodyCopy).CombinedOutput(); err != nil {
		t.Fatalf("cp: %v %.200s", err, output)
	}

	// The restore into a new database.
	control, err := pgxpool.New(ctx, read(adminRef).String())
	if err != nil {
		t.Fatal(err)
	}
	restored := "freightctl_restored_" + strings.ReplaceAll(secure.NewID(), "-", "")
	if _, err = control.Exec(ctx, "CREATE DATABASE "+pgx.Identifier{restored}.Sanitize()); err != nil {
		control.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		defer control.Close()
		if _, err := control.Exec(context.Background(), "DROP DATABASE "+pgx.Identifier{restored}.Sanitize()+" WITH (FORCE)"); err != nil {
			t.Error(err)
		}
	})
	in2, err := os.Open(dump)
	if err != nil {
		t.Fatal(err)
	}
	restore := exec.CommandContext(ctx, "docker", "exec", "-i", container, "pg_restore", "-U", "postgres", "--single-transaction", "--exit-on-error", "-d", restored)
	restore.Stdin = in2
	if output, err := restore.CombinedOutput(); err != nil {
		t.Fatalf("stock pg_restore: %v %.400s", err, output)
	}
	in2.Close()
	refs := map[string]string{}
	for name, ref := range map[string]string{"admin": in.adminDSN, "runtime": in.runtimeDSN} {
		u := read(ref)
		u.Path = "/" + restored
		path := filepath.Join(dir, "restored-"+name+".dsn")
		if err = os.WriteFile(path, []byte(u.String()), 0o600); err != nil {
			t.Fatal(err)
		}
		refs[name] = path
	}
	// A dump carries no database-level privileges, so the restored database
	// lets every role create temporary tables again: the runtime's startup
	// gate refuses it until init (or restore-hold) takes that back.
	if early, err := store.Open(ctx, refs["runtime"]); !errors.Is(err, store.ErrTemporaryTables) {
		if early != nil {
			early.Pool.Close()
		}
		t.Fatal("the runtime started on a freshly restored database", err)
	}
	// init, as after any upgrade: it does not acknowledge the restore.
	if err = store.Migrate(ctx, refs["admin"], filepath.Join(filepath.Dir(adminRef), "pg-runtime-password")); err != nil {
		t.Fatal("init on the restored database", err)
	}
	db, err := store.Open(ctx, refs["runtime"])
	if err != nil {
		t.Fatal(err)
	}
	defer db.Pool.Close()
	disk, err := custody.OpenExisting(custodyCopy)
	if err != nil {
		t.Fatal(err)
	}
	defer disk.Close()
	engine := &delivery.Service{Custody: &custody.Service{DB: db, Disk: disk, MaxFile: 8 << 20, MaxStored: 64 << 20}}

	// Work without the restore step is refused, also for a delivery approved
	// after the restore.
	later := queue(engine, "later.csv")
	for _, d := range []*store.Delivery{backedUp, later} {
		if _, err = engine.Work(ctx, in.scope, d.ID); !errors.Is(err, store.ErrRestoreUnacknowledged) {
			t.Fatalf("work on %s before restore-hold: %v", d.ID, err)
		}
	}
	if entries, _ := os.ReadDir(receiver.inbox); len(entries) != 0 {
		t.Fatalf("the receiver holds %d files before restore-hold", len(entries))
	}
	held, err := store.HoldAfterRestore(ctx, refs["admin"])
	if err != nil || held.Held != 2 || !held.Restored {
		t.Fatalf("restore-hold: %+v %v", held, err)
	}
	if again, err := store.HoldAfterRestore(ctx, refs["admin"]); err != nil || again.Restored || again.Held != 0 {
		t.Fatalf("a second restore-hold: %+v %v", again, err)
	}
	now, err := engine.Status(ctx, in.scope, backedUp.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = engine.Command(ctx, in.scope, backedUp.ID, "restore-ack-release", "release", now.DefinitionHash, now.Revision); err != nil {
		t.Fatal("release", err)
	}
	if done, err := engine.Work(ctx, in.scope, backedUp.ID); err != nil || done.State != "succeeded" {
		t.Fatalf("the released delivery: %v %+v", err, done)
	}
	if got, err := os.ReadFile(filepath.Join(receiver.inbox, backedUp.ID+"-queued.csv")); err != nil || !bytes.Equal(got, data) {
		t.Fatal("the released delivery did not arrive", err)
	}
}

//go:build integration && restoredrill

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/jackc/pgx/v5"
)

// TestRetentionRestoreDrillReappliesTheLedger is a real disaster drill on
// throwaway databases inside the task-owned PostgreSQL container: stock
// pg_dump backs up the database and the custody directory is copied; a file
// is deleted after the backup and the deletion ledger exported; stock
// pg_restore then brings the old copy back into a new database, which shows
// the deleted bytes alive again and no tombstone. Re-applying the ledger
// through the real command deletes them again and nothing else.
func TestRetentionRestoreDrillReappliesTheLedger(t *testing.T) {
	container := os.Getenv("FREIGHTCTL_RESTORE_DRILL_CONTAINER")
	if !strings.HasPrefix(container, "freightctl") {
		t.Fatal("FREIGHTCTL_RESTORE_DRILL_CONTAINER must name the task-owned freightctl PostgreSQL container")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	adminRef, runtimeRef := os.Getenv("FREIGHTCTL_TEST_ADMIN_FILE"), os.Getenv("FREIGHTCTL_TEST_RUNTIME_FILE")
	if adminRef == "" || runtimeRef == "" {
		t.Fatal("real PostgreSQL references required")
	}
	dir := t.TempDir()
	adminSecret, err := secure.ReadSecret(adminRef, 4096)
	if err != nil {
		t.Fatal(err)
	}
	admin, err := pgx.Connect(ctx, string(adminSecret.Bytes))
	adminSecret.Close()
	if err != nil {
		t.Fatal("drill admin connection failed")
	}
	t.Cleanup(func() { admin.Close(context.Background()) }) // runs after the database drops below
	suffix := strings.ReplaceAll(secure.NewID(), "-", "")
	original, restored := "freightctl_drill_a_"+suffix, "freightctl_drill_b_"+suffix
	refsFor := func(name string) (string, string) {
		t.Helper()
		out := []string{}
		for _, source := range []string{adminRef, runtimeRef} {
			b, err := secure.ReadSecret(source, 4096)
			if err != nil {
				t.Fatal(err)
			}
			u, err := url.Parse(string(b.Bytes))
			b.Close()
			if err != nil {
				t.Fatal("fixture DSN parse failed")
			}
			u.Path = "/" + name
			p := filepath.Join(t.TempDir(), "database.dsn")
			if err = os.WriteFile(p, []byte(u.String()), 0o600); err != nil {
				t.Fatal(err)
			}
			out = append(out, p)
		}
		return out[0], out[1]
	}
	for _, name := range []string{original, restored} {
		if _, err = admin.Exec(ctx, "CREATE DATABASE "+pgx.Identifier{name}.Sanitize()+" TEMPLATE template0"); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if _, err := admin.Exec(context.Background(), "DROP DATABASE "+pgx.Identifier{name}.Sanitize()+" WITH (FORCE)"); err != nil {
				t.Error(err)
			}
		})
	}
	adminA, runtimeA := refsFor(original)
	adminB, runtimeB := refsFor(restored)
	if err = store.Migrate(ctx, adminA, filepath.Join(filepath.Dir(adminRef), "pg-runtime-password")); err != nil {
		t.Fatal(err)
	}
	scope := store.Scope{Tenant: secure.NewID(), Partner: secure.NewID()}
	token := filepath.Join(dir, "token")
	if err = secure.WriteToken(token); err != nil {
		t.Fatal(err)
	}
	if err = store.Provision(ctx, adminA, scope.Tenant, scope.Partner, token); err != nil {
		t.Fatal(err)
	}
	secret, err := secure.ReadSecret(token, 64)
	if err != nil {
		t.Fatal(err)
	}
	scope.TokenHash = secure.Digest(secret.Bytes)
	secret.Close()

	liveStorage := filepath.Join(dir, "custody-live")
	disk, err := custody.Open(liveStorage)
	if err != nil {
		t.Fatal(err)
	}
	db, err := store.Open(ctx, runtimeA)
	if err != nil {
		t.Fatal(err)
	}
	service := &custody.Service{DB: db, Disk: disk, MaxFile: 1 << 20, MaxStored: 8 << 20}
	put := func(name string) *store.File {
		t.Helper()
		data := []byte("restore drill " + name)
		f, _, err := service.Accept(ctx, scope, "drill-"+name, int64(len(data)), secure.Digest(data), bytes.NewReader(data))
		if err != nil {
			t.Fatal(err)
		}
		return f
	}
	kept, earlier, later := put("kept"), put("deleted-before-backup"), put("deleted-after-backup")
	if _, err = service.DeleteFile(ctx, scope, "drill-delete-earlier", earlier.ID, "operator"); err != nil {
		t.Fatal(err)
	}

	// Backup: stock pg_dump of the whole database, then a copy of custody.
	dump := filepath.Join(dir, "backup.pgdump")
	dumpFile, err := os.OpenFile(dump, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, "docker", "exec", container, "pg_dump", "--no-password", "--username=postgres", "--dbname="+original, "--format=custom", "--lock-wait-timeout=10000")
	cmd.Stdout, cmd.Stderr = dumpFile, &stderr
	if err = cmd.Run(); err != nil {
		t.Fatalf("pg_dump: %v %s", err, stderr.String())
	}
	if err = dumpFile.Close(); err != nil {
		t.Fatal(err)
	}
	backupStorage := filepath.Join(dir, "custody-backup")
	copyTree(t, liveStorage, backupStorage)

	// After the backup: one more deletion, then the operator exports the ledger.
	if _, err = service.DeleteFile(ctx, scope, "drill-delete-later", later.ID, "operator"); err != nil {
		t.Fatal(err)
	}
	disk.Close()
	db.Pool.Close()
	command := func(runtime, storage, name string, extra ...string) ([]byte, error) {
		t.Helper()
		output, err := os.CreateTemp(t.TempDir(), "command-output-*")
		if err != nil {
			t.Fatal(err)
		}
		previous := os.Stdout
		os.Stdout = output
		defer func() { os.Stdout = previous; output.Close() }()
		err = run(append([]string{name, "-dsn-file", runtime, "-token-file", token, "-tenant", scope.Tenant, "-partner", scope.Partner, "-storage", storage}, extra...))
		if _, e := output.Seek(0, 0); e != nil {
			t.Fatal(e)
		}
		body, e := io.ReadAll(io.LimitReader(output, 32<<10))
		if e != nil {
			t.Fatal(e)
		}
		return body, err
	}
	ledgerPath := filepath.Join(dir, "deletion-ledger.json")
	if out, err := command(runtimeA, liveStorage, "retention-ledger-export", "-output", ledgerPath); err != nil {
		t.Fatalf("ledger export: %v %s", err, out)
	}

	// Disaster: stock pg_restore of the old dump into a new database, and the
	// old custody copy as the new custody root.
	in, err := os.Open(dump)
	if err != nil {
		t.Fatal(err)
	}
	stderr.Reset()
	cmd = exec.CommandContext(ctx, "docker", "exec", "-i", container, "pg_restore", "--no-password", "--username=postgres", "--dbname="+restored, "--single-transaction", "--exit-on-error")
	cmd.Stdin, cmd.Stderr = in, &stderr
	err = cmd.Run()
	in.Close()
	if err != nil {
		t.Fatalf("pg_restore: %v %s", err, stderr.String())
	}
	restoredStorage := filepath.Join(dir, "custody-restored")
	copyTree(t, backupStorage, restoredStorage)
	// The documented step after any restore: hold in-flight deliveries (none
	// here), take back the temporary-table privilege the restored database
	// grants every role, and acknowledge the restore.
	if held, err := store.HoldAfterRestore(ctx, adminB); err != nil || held.Held != 0 || !held.Restored {
		t.Fatalf("restore-hold: %+v %v", held, err)
	}
	rdb, err := store.Open(ctx, runtimeB) // the full startup gate: roles, temporary tables, forced RLS, migration ledger
	if err != nil {
		t.Fatalf("restored database failed the runtime gate: %v", err)
	}
	defer rdb.Pool.Close()
	rdisk, err := custody.OpenExisting(restoredStorage)
	if err != nil {
		t.Fatal(err)
	}
	rservice := &custody.Service{DB: rdb, Disk: rdisk, MaxFile: 1 << 20, MaxStored: 8 << 20}
	state := func(f *store.File) string {
		t.Helper()
		view, err := rdb.FileRetention(ctx, scope, f.ID)
		if err != nil {
			t.Fatal(err)
		}
		return view.State
	}
	if state(later) == "deleted" || state(earlier) != "deleted" || state(kept) == "deleted" {
		t.Fatal("restored copy does not show the pre-deletion state")
	}
	if _, stream, err := rservice.Download(ctx, scope, later.ID); err != nil {
		t.Fatalf("the restore did not bring the later-deleted bytes back, so the drill proves nothing: %v", err)
	} else {
		stream.Close()
	}
	rdisk.Close()

	out, err := command(runtimeB, restoredStorage, "retention-ledger-reapply", "-request-file", ledgerPath, "-idempotency-key", "drill-reapply")
	var result custody.ReapplyResult
	if err != nil || json.Unmarshal(out, &result) != nil {
		t.Fatalf("reapply: %v %s", err, out)
	}
	if result.Deleted != 1 || result.Outcomes[later.ID] != "deleted" || result.Outcomes[earlier.ID] != "already_deleted" || len(result.Outcomes) != 2 {
		t.Fatalf("reapply outcomes: %+v", result)
	}
	if state(later) != "deleted" || state(earlier) != "deleted" || state(kept) == "deleted" {
		t.Fatal("re-applied ledger left the wrong states")
	}
	if _, err = os.Lstat(filepath.Join(restoredStorage, custody.Name(scope.Tenant, scope.Partner, later.ID))); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("re-applied deletion left the restored object: %v", err)
	}
	if _, err = os.Lstat(filepath.Join(restoredStorage, custody.Name(scope.Tenant, scope.Partner, kept.ID))); err != nil {
		t.Fatalf("re-apply touched a kept object: %v", err)
	}
	st, _ := os.Stat(dump)
	t.Logf("restore drill: pg_dump %d bytes; later-deleted bytes came back and were deleted again; earlier deletion survived the restore; kept file untouched", st.Size())
}

// copyTree copies a custody directory the way a file-level backup would,
// keeping each entry's permission bits.
func copyTree(t *testing.T, from, to string) {
	t.Helper()
	err := filepath.WalkDir(from, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(from, path)
		if err != nil {
			return err
		}
		target := filepath.Join(to, rel)
		info, err := d.Info()
		if err != nil {
			return err
		}
		if d.IsDir() {
			return os.MkdirAll(target, info.Mode().Perm()|0o700)
		}
		if !info.Mode().IsRegular() {
			return errors.New("custody holds a non-regular entry")
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		return os.WriteFile(target, data, info.Mode().Perm())
	})
	if err != nil {
		t.Fatal(err)
	}
	// Restore directory modes after their contents are written.
	err = filepath.WalkDir(from, func(path string, d fs.DirEntry, err error) error {
		if err != nil || !d.IsDir() {
			return err
		}
		rel, _ := filepath.Rel(from, path)
		info, err := d.Info()
		if err != nil {
			return err
		}
		return os.Chmod(filepath.Join(to, rel), info.Mode().Perm())
	})
	if err != nil {
		t.Fatal(err)
	}
}

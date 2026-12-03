//go:build integration

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/store"
)

// TestDeletionLedgerReappliesDeletionsAfterARestore exports a partner's
// deletion ledger through the real command, then re-applies it to the state
// a whole-system restore from before a deletion leaves behind: the file is
// back on disk and its tombstone is gone. Only exact size and SHA-256 matches
// are deleted, and the ordinary rules (holds) still refuse.
func TestDeletionLedgerReappliesDeletionsAfterARestore(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	adminRef, runtimeRef := os.Getenv("FREIGHTCTL_TEST_ADMIN_FILE"), os.Getenv("FREIGHTCTL_TEST_RUNTIME_FILE")
	if adminRef == "" || runtimeRef == "" {
		t.Fatal("real PostgreSQL references required")
	}
	dir := t.TempDir()
	scope := store.Scope{Tenant: secure.NewID(), Partner: secure.NewID()}
	token := filepath.Join(dir, "token")
	if err := secure.WriteToken(token); err != nil {
		t.Fatal(err)
	}
	if err := store.Provision(ctx, adminRef, scope.Tenant, scope.Partner, token); err != nil {
		t.Fatal(err)
	}
	secret, err := secure.ReadSecret(token, 64)
	if err != nil {
		t.Fatal(err)
	}
	scope.TokenHash = secure.Digest(secret.Bytes)
	secret.Close()
	storage := filepath.Join(dir, "custody")
	disk, err := custody.Open(storage)
	if err != nil {
		t.Fatal(err)
	}
	db, err := store.Open(ctx, runtimeRef)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Pool.Close)
	service := &custody.Service{DB: db, Disk: disk, MaxFile: 1 << 20, MaxStored: 8 << 20}
	put := func(name string) *store.File {
		t.Helper()
		data := []byte("ledger fixture " + name)
		f, _, err := service.Accept(ctx, scope, "ledger-"+name, int64(len(data)), secure.Digest(data), bytes.NewReader(data))
		if err != nil {
			t.Fatal(err)
		}
		return f
	}
	gone, restored, mismatched, held := put("gone"), put("restored"), put("mismatched"), put("held")
	if _, err = service.DeleteFile(ctx, scope, "ledger-delete-gone", gone.ID, "operator"); err != nil {
		t.Fatal(err)
	}
	if _, err = db.PlaceLegalHold(ctx, scope, "ledger-hold", held.ID, "CASE-9"); err != nil {
		t.Fatal(err)
	}
	disk.Close()

	command := func(name string, extra ...string) ([]byte, error) {
		t.Helper()
		output, err := os.CreateTemp(t.TempDir(), "command-output-*")
		if err != nil {
			t.Fatal(err)
		}
		previous := os.Stdout
		os.Stdout = output
		defer func() { os.Stdout = previous; output.Close() }()
		err = run(append([]string{name, "-dsn-file", runtimeRef, "-token-file", token, "-tenant", scope.Tenant, "-partner", scope.Partner, "-storage", storage}, extra...))
		if _, e := output.Seek(0, 0); e != nil {
			t.Fatal(e)
		}
		body, e := io.ReadAll(io.LimitReader(output, 32<<10))
		if e != nil {
			t.Fatal(e)
		}
		return body, err
	}
	exported := filepath.Join(dir, "ledger.json")
	if out, err := command("retention-ledger-export", "-output", exported); err != nil {
		t.Fatalf("export: %v %s", err, out)
	}
	if st, err := os.Stat(exported); err != nil || st.Mode().Perm()&0o222 != 0 || st.Mode().Perm()&0o077 != 0 {
		t.Fatalf("ledger must be private and read-only: %v %v", st, err)
	}
	if out, err := command("retention-ledger-export", "-output", exported); err == nil {
		t.Fatalf("export overwrote an existing ledger: %s", out)
	}
	ledger, err := readDeletionLedger(exported)
	if err != nil || len(ledger.Entries) != 1 || ledger.Entries[0].FileID != gone.ID || ledger.Entries[0].SHA256 != gone.SHA256 || ledger.Entries[0].Size != gone.Size || ledger.Entries[0].State != "deleted" {
		t.Fatalf("exported ledger: %+v %v", ledger, err)
	}

	// The restored system: 'restored' had been deleted after the backup, so it
	// is on disk again with no tombstone. The ledger names it exactly.
	entry := func(f *store.File, digest string) store.DeletionLedgerEntry {
		return store.DeletionLedgerEntry{FileID: f.ID, Size: f.Size, SHA256: digest, Reason: "operator", State: "deleted", RequestedAt: time.Now().UTC()}
	}
	absent := store.DeletionLedgerEntry{FileID: secure.NewID(), Size: 1, SHA256: secure.Digest([]byte("x")), Reason: "operator", State: "deleted", RequestedAt: time.Now().UTC()}
	ledger.Entries = append(ledger.Entries, entry(restored, restored.SHA256), entry(mismatched, secure.Digest([]byte("other bytes"))), entry(held, held.SHA256), absent)
	reapply := filepath.Join(dir, "reapply.json")
	raw, _ := json.Marshal(ledger)
	if err = os.WriteFile(reapply, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := command("retention-ledger-reapply", "-request-file", reapply, "-idempotency-key", "after-restore")
	var result custody.ReapplyResult
	if err != nil || json.Unmarshal(out, &result) != nil {
		t.Fatalf("reapply: %v %s", err, out)
	}
	want := map[string]string{gone.ID: "already_deleted", restored.ID: "deleted", mismatched.ID: "digest_mismatch", held.ID: "legal_hold", absent.FileID: "absent"}
	if result.Deleted != 1 || len(result.Outcomes) != len(want) {
		t.Fatalf("outcomes: %+v", result)
	}
	for id, w := range want {
		if result.Outcomes[id] != w {
			t.Fatalf("%s: want %s, got %+v", id, w, result.Outcomes)
		}
	}
	for f, state := range map[*store.File]string{restored: "deleted", mismatched: "deletable", held: "held"} {
		if view, err := db.FileRetention(ctx, scope, f.ID); err != nil || view.State != state {
			t.Fatalf("%s: want %s, got %+v %v", f.ID, state, view, err)
		}
	}
	if _, err = os.Lstat(filepath.Join(storage, custody.Name(scope.Tenant, scope.Partner, restored.ID))); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("re-applied deletion left the object: %v", err)
	}
	// Running it again is safe: everything it deleted is now already_deleted.
	if out, err = command("retention-ledger-reapply", "-request-file", reapply, "-idempotency-key", "after-restore"); err != nil || json.Unmarshal(out, &result) != nil || result.Deleted != 0 || result.Outcomes[restored.ID] != "already_deleted" {
		t.Fatalf("second reapply: %v %s", err, out)
	}
	// A ledger for another partner is refused before anything is read.
	ledger.Partner = secure.NewID()
	raw, _ = json.Marshal(ledger)
	foreign := filepath.Join(dir, "foreign.json")
	if err = os.WriteFile(foreign, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err = command("retention-ledger-reapply", "-request-file", foreign, "-idempotency-key", "foreign"); !errors.Is(err, store.ErrRetentionInput) {
		t.Fatalf("foreign ledger accepted: %v", err)
	}
}

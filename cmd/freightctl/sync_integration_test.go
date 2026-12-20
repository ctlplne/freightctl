//go:build integration

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http/httptest"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/api"
	"github.com/ctlplne/freightctl/internal/audit"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/store"
)

// Two copies of a shared binder: a local folder and the /team folder on a
// real HTTPS server backed by PostgreSQL and custody. Each step changes one
// or both sides and checks that sync copies one-sided changes, never
// overwrites a two-sided change, never propagates a deletion on its own,
// that a person's --keep-local decision settles a conflict, and that
// --delete-remote and --delete-local carry out exactly the deletions a
// person approved, only while the other side holds the agreed version.
func TestSyncKeepsAFolderInStepWithoutOverwritingOrDeleting(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	adminRef, runtimeRef := os.Getenv("FREIGHTCTL_TEST_ADMIN_FILE"), os.Getenv("FREIGHTCTL_TEST_RUNTIME_FILE")
	if adminRef == "" || runtimeRef == "" {
		t.Fatal("real PostgreSQL references required")
	}
	dir := t.TempDir()
	scope := store.Scope{Tenant: secure.NewID(), Partner: secure.NewID()}
	token := filepath.Join(dir, "sync.token")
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
	tokenValue := string(secret.Bytes)
	scope.TokenHash = secure.Digest(secret.Bytes)
	secret.Close()
	disk, err := custody.Open(filepath.Join(dir, "custody"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { disk.Close() })
	db, err := store.Open(ctx, runtimeRef)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Pool.Close)
	service := &custody.Service{DB: db, Disk: disk, MaxFile: 1 << 20, MaxStored: 64 << 20, NamespaceMaxEntries: 1000}
	server := httptest.NewTLSServer(api.New(service, &audit.Service{DB: db}))
	t.Cleanup(server.Close)
	ca := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	mode := uint32(0o750)
	if _, err = service.PathCommand(ctx, scope, "sync-team", store.PathCommand{Operation: "mkdir", Path: "/team", Mode: &mode}); err != nil {
		t.Fatal(err)
	}
	put := func(p string, data string) {
		t.Helper()
		target := custody.UploadTarget{Path: p}
		if e, err := service.StatPath(ctx, scope, p); err == nil {
			target.ExpectedRevision = &e.Revision
		}
		if _, _, err := service.AcceptAt(ctx, scope, "seed-"+secure.NewID(), int64(len(data)), secure.Digest([]byte(data)), strings.NewReader(data), target); err != nil {
			t.Fatal(p, err)
		}
	}
	remote := func(p string) (string, bool) {
		t.Helper()
		_, stream, err := service.DownloadPath(ctx, scope, p)
		if errors.Is(err, store.ErrNotFound) {
			return "", false
		}
		if err != nil {
			t.Fatal(p, err)
		}
		defer stream.Close()
		b, err := io.ReadAll(stream)
		if err != nil {
			t.Fatal(err)
		}
		return string(b), true
	}
	local := filepath.Join(dir, "binder")
	if err := os.Mkdir(local, 0o700); err != nil {
		t.Fatal(err)
	}
	write := func(rel, data string) {
		t.Helper()
		p := filepath.Join(local, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	read := func(rel string) string {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(local, filepath.FromSlash(rel)))
		if err != nil {
			t.Fatal(rel, err)
		}
		return string(b)
	}
	sync := func(extra ...string) (*syncReport, error) {
		t.Helper()
		var out bytes.Buffer
		args := append([]string{"--url", server.URL, "--tenant", scope.Tenant, "--partner", scope.Partner, "--token-file", token, "--ca-file", ca, "--local", local, "--remote", "/team", "--timeout", "1m"}, extra...)
		err := runSync(args, &out)
		if strings.Contains(out.String(), tokenValue) {
			t.Fatal("sync report leaked the credential")
		}
		var r syncReport
		d := json.NewDecoder(&out)
		d.DisallowUnknownFields()
		if derr := d.Decode(&r); derr != nil {
			t.Fatalf("report is not JSON: %v", derr)
		}
		return &r, err
	}
	paths := func(c []syncChange) string {
		var p []string
		for _, x := range c {
			p = append(p, x.Path)
		}
		return strings.Join(p, ",")
	}

	// 1. First run: a remote-only file comes down; a name on both sides
	// with the same bytes is agreed without a conflict.
	put("/team/a.csv", "a,1\n")
	put("/team/same.txt", "identical\n")
	write("/same.txt", "identical\n")
	r, err := sync()
	if err != nil || r.Result != "synced" || paths(r.Downloaded) != "/a.csv" || paths(r.Resolved) != "/same.txt" || len(r.Uploaded) != 0 || len(r.Conflicts) != 0 {
		t.Fatalf("first run: %+v %v", r, err)
	}
	if read("/a.csv") != "a,1\n" {
		t.Fatal("downloaded bytes")
	}
	if info, err := os.Stat(filepath.Join(local, syncStateName)); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("state file: %v %v", info, err)
	}

	// 2. Local-only files go up, creating the remote subfolder.
	write("/b.csv", "b,1\n")
	write("/sub/c.txt", "c base\n")
	if r, err = sync(); err != nil || r.Result != "synced" || paths(r.Uploaded) != "/b.csv,/sub/c.txt" {
		t.Fatalf("upload run: %+v %v", r, err)
	}
	if got, _ := remote("/team/sub/c.txt"); got != "c base\n" {
		t.Fatalf("remote c.txt %q", got)
	}

	// 3. Nothing changed: nothing moves.
	if r, err = sync(); err != nil || r.Result != "synced" || r.Unchanged != 4 || len(r.Uploaded)+len(r.Downloaded)+len(r.Resolved) != 0 {
		t.Fatalf("idempotent run: %+v %v", r, err)
	}

	// 4. A local edit replaces exactly the agreed remote revision.
	write("/a.csv", "a,2\n")
	if r, err = sync(); err != nil || paths(r.Uploaded) != "/a.csv" || r.Uploaded[0].Revision < 2 {
		t.Fatalf("local edit: %+v %v", r, err)
	}
	if got, _ := remote("/team/a.csv"); got != "a,2\n" {
		t.Fatalf("remote a.csv %q", got)
	}

	// 5. A remote edit replaces the unchanged local file.
	put("/team/b.csv", "b,2\n")
	if r, err = sync(); err != nil || paths(r.Downloaded) != "/b.csv" || read("/b.csv") != "b,2\n" {
		t.Fatalf("remote edit: %+v %v", r, err)
	}

	// 6. Both sides changed: nothing is overwritten. The remote revision is
	// saved beside the local file, which keeps its own bytes, and the copy
	// never goes up as a new file. A second run reports the same conflict
	// without fetching again.
	write("/sub/c.txt", "c local\n")
	put("/team/sub/c.txt", "c remote\n")
	r, err = sync()
	if err != nil || r.Result != "attention" || len(r.Conflicts) != 1 || len(r.Uploaded)+len(r.Downloaded) != 0 {
		t.Fatalf("conflict: %+v %v", r, err)
	}
	c := r.Conflicts[0]
	if !strings.HasPrefix(c.Copy, "/sub/c (freightctl r") || !strings.HasSuffix(c.Copy, ").txt") || read(c.Copy) != "c remote\n" || read("/sub/c.txt") != "c local\n" {
		t.Fatalf("conflict copy: %+v", c)
	}
	if got, _ := remote("/team/sub/c.txt"); got != "c remote\n" {
		t.Fatalf("remote overwritten during conflict: %q", got)
	}
	if r, err = sync(); err != nil || len(r.Conflicts) != 1 || r.Conflicts[0] != c || len(r.Uploaded)+len(r.Downloaded) != 0 {
		t.Fatalf("repeated conflict: %+v %v", r, err)
	}
	if _, found := remote("/team" + c.Copy); found {
		t.Fatal("conflict copy was uploaded")
	}

	// 7. A person keeps the local version: it replaces exactly the remote
	// revision the conflict saw, and the next run is quiet again.
	if r, err = sync("--keep-local", "/sub/c.txt"); err != nil || paths(r.Resolved) != "/sub/c.txt" || len(r.Conflicts) != 0 {
		t.Fatalf("keep local: %+v %v", r, err)
	}
	if got, _ := remote("/team/sub/c.txt"); got != "c local\n" {
		t.Fatalf("kept local not uploaded: %q", got)
	}
	if r, err = sync(); err != nil || r.Result != "synced" {
		t.Fatalf("after resolution: %+v %v", r, err)
	}
	if _, err = sync("--keep-local", "/sub/c.txt"); err == nil {
		t.Fatal("--keep-local accepted with no recorded conflict")
	}

	// 8. Deletions are reported, never propagated, on either side.
	if err = os.Remove(filepath.Join(local, "a.csv")); err != nil {
		t.Fatal(err)
	}
	entry, err := service.StatPath(ctx, scope, "/team/b.csv")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = service.PathCommand(ctx, scope, "sync-remove-b", store.PathCommand{Operation: "remove", Path: "/team/b.csv", ExpectedRevision: &entry.Revision}); err != nil {
		t.Fatal(err)
	}
	r, err = sync()
	if err != nil || r.Result != "attention" || strings.Join(r.PendingLocalDeletions, ",") != "/a.csv" || strings.Join(r.PendingRemoteDeletions, ",") != "/b.csv" {
		t.Fatalf("deletions: %+v %v", r, err)
	}
	if got, found := remote("/team/a.csv"); !found || got != "a,2\n" || read("/b.csv") != "b,2\n" {
		t.Fatal("a deletion was propagated")
	}

	// 8b. A person approves deletions from that report. An approval for the
	// wrong side, or for a path that is not pending, stops the run before
	// anything moves.
	gone := func(rel string) bool {
		_, err := os.Stat(filepath.Join(local, filepath.FromSlash(rel)))
		return errors.Is(err, os.ErrNotExist)
	}
	for _, wrong := range [][]string{{"--delete-remote", "/b.csv"}, {"--delete-local", "/a.csv"}, {"--delete-remote", "/same.txt"}, {"--delete-local", "/nowhere.txt"},
		{"--delete-remote", "/a.csv", "--delete-local", "/a.csv"}} {
		if _, err = sync(wrong...); err == nil || !strings.Contains(err.Error(), "not a pending deletion") {
			t.Fatalf("approval %v accepted: %v", wrong, err)
		}
	}
	if got, found := remote("/team/a.csv"); !found || got != "a,2\n" || read("/b.csv") != "b,2\n" {
		t.Fatal("a refused approval deleted something")
	}
	r, err = sync("--delete-remote", "/a.csv")
	if err != nil || r.Result != "attention" || strings.Join(r.DeletedRemote, ",") != "/a.csv" || len(r.DeletedLocal) != 0 || strings.Join(r.PendingRemoteDeletions, ",") != "/b.csv" || len(r.PendingLocalDeletions) != 0 {
		t.Fatalf("approved remote deletion: %+v %v", r, err)
	}
	if _, found := remote("/team/a.csv"); found {
		t.Fatal("the approved remote deletion left the remote copy")
	}
	if _, err = sync("--delete-remote", "/a.csv"); err == nil {
		t.Fatal("a carried-out approval was accepted again")
	}
	r, err = sync("--delete-local", "/b.csv")
	if err != nil || r.Result != "synced" || strings.Join(r.DeletedLocal, ",") != "/b.csv" || len(r.PendingRemoteDeletions) != 0 || !gone("/b.csv") {
		t.Fatalf("approved local deletion: %+v %v", r, err)
	}
	// A copy that changed after the report is never deleted: the change is
	// carried over instead.
	write("/d.txt", "d\n")
	write("/e.txt", "e\n")
	if r, err = sync(); err != nil || paths(r.Uploaded) != "/d.txt,/e.txt" {
		t.Fatalf("d and e: %+v %v", r, err)
	}
	for _, p := range []string{"/team/d.txt"} {
		entry, err := service.StatPath(ctx, scope, p)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = service.PathCommand(ctx, scope, "sync-remove-"+path.Base(p), store.PathCommand{Operation: "remove", Path: p, ExpectedRevision: &entry.Revision}); err != nil {
			t.Fatal(err)
		}
	}
	write("/d.txt", "d changed here\n")
	if err = os.Remove(filepath.Join(local, "e.txt")); err != nil {
		t.Fatal(err)
	}
	put("/team/e.txt", "e changed there\n")
	if _, err = sync("--delete-local", "/d.txt"); err == nil || read("/d.txt") != "d changed here\n" {
		t.Fatalf("a changed local copy was approved for deletion: %v", err)
	}
	if _, err = sync("--delete-remote", "/e.txt"); err == nil {
		t.Fatal("a changed remote copy was approved for deletion")
	}
	if got, found := remote("/team/e.txt"); !found || got != "e changed there\n" {
		t.Fatal("the changed remote copy was deleted")
	}
	if r, err = sync(); err != nil || r.Result != "synced" || paths(r.Uploaded) != "/d.txt" || paths(r.Downloaded) != "/e.txt" {
		t.Fatalf("changes carried over instead of deleted: %+v %v", r, err)
	}

	// 9. A state file belongs to one tenant, partner and pair of folders.
	var out bytes.Buffer
	err = runSync([]string{"--url", server.URL, "--tenant", scope.Tenant, "--partner", scope.Partner, "--token-file", token, "--ca-file", ca, "--local", local, "--remote", "/", "--timeout", "1m"}, &out)
	if !errors.Is(err, errSyncState) {
		t.Fatalf("state reused for another remote folder: %v", err)
	}

	// 10. A watcher keeps the folder in step until stopped. While it runs it
	// holds the state file's lock, so a run started by hand is refused
	// instead of replacing the watcher's state. Approvals need a single run.
	base := []string{"--url", server.URL, "--tenant", scope.Tenant, "--partner", scope.Partner, "--token-file", token, "--ca-file", ca, "--local", local, "--remote", "/team", "--timeout", "1m"}
	for _, wrong := range [][]string{{"--every", "500ms"}, {"--every", "25h"}, {"--every", "1s", "--keep-local", "/d.txt"}, {"--every", "1s", "--delete-remote", "/d.txt"}} {
		// Refused at once; a watcher wrongly started ends with this context.
		short, stop := context.WithTimeout(ctx, 5*time.Second)
		err = runSyncContext(short, append(append([]string{}, base...), wrong...), io.Discard)
		stop()
		if !errors.Is(err, errSyncEvery) {
			t.Fatalf("watcher options %v: %v", wrong, err)
		}
	}
	watchCtx, stopWatch := context.WithCancel(ctx)
	defer stopWatch()
	var watchOut syncBuffer
	watched := make(chan error, 1)
	go func() {
		watched <- runSyncContext(watchCtx, append(append([]string{}, base...), "--every", "1s"), &watchOut)
	}()
	waitFor := func(what string, done func() bool) {
		t.Helper()
		for deadline := time.Now().Add(20 * time.Second); !done(); time.Sleep(100 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("the watcher never %s; reports so far:\n%s", what, watchOut.String())
			}
		}
	}
	waitFor("finished a first run", func() bool { return strings.Count(watchOut.String(), "\n") >= 1 })
	// Refused before it reads anything, so it prints no report.
	var busyOut bytes.Buffer
	if err = runSync(base, &busyOut); !errors.Is(err, errSyncBusy) || busyOut.Len() != 0 {
		t.Fatalf("a run by hand while the watcher holds the state: %v %q", err, busyOut.String())
	}
	write("/w.txt", "written while watched\n")
	waitFor("uploaded a new local file", func() bool { got, found := remote("/team/w.txt"); return found && got == "written while watched\n" })
	put("/team/v.txt", "arrived while watched\n")
	waitFor("downloaded a new remote file", func() bool {
		b, err := os.ReadFile(filepath.Join(local, "v.txt"))
		return err == nil && string(b) == "arrived while watched\n"
	})
	stopWatch()
	select {
	case err = <-watched:
		if err != nil {
			t.Fatalf("a stopped watcher: %v", err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("the watcher did not stop")
	}
	lines := strings.Split(strings.TrimSpace(watchOut.String()), "\n")
	for _, line := range lines {
		var r syncReport
		d := json.NewDecoder(strings.NewReader(line))
		d.DisallowUnknownFields()
		if d.Decode(&r) != nil || (r.Result != "synced" && r.Result != "stopped") {
			t.Fatalf("watcher report line %q", line)
		}
	}
	if len(lines) < 3 {
		t.Fatalf("the watcher printed %d reports, want at least 3", len(lines))
	}
	// The lock left with the watcher.
	if r, err = sync(); err != nil || r.Result != "synced" {
		t.Fatalf("a run after the watcher stopped: %+v %v", r, err)
	}
}

// syncBuffer is a bytes.Buffer safe to read while the watcher writes.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

//go:build integration && (linux || darwin)

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/api"
	"github.com/ctlplne/freightctl/internal/audit"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/store"
)

// TestSyncReadsOnlyLocalFilesThatChanged runs sync against a real HTTPS
// server on PostgreSQL and custody and counts the local files each run
// reads. Files whose size, times, inode and device still match the stamp
// of their agreed version are not read again; a file rewritten with the
// same size and its modification time set back, a file touched, a file
// replaced by a copy and a file just downloaded are each read once; a file
// written moments before a read is read again on the next run; --rehash
// reads everything.
func TestSyncReadsOnlyLocalFilesThatChanged(t *testing.T) {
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
	local := filepath.Join(dir, "binder")
	if err := os.Mkdir(local, 0o700); err != nil {
		t.Fatal(err)
	}
	write := func(name, data string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(local, name), []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	remote := func(p string) string {
		t.Helper()
		_, stream, err := service.DownloadPath(ctx, scope, p)
		if err != nil {
			t.Fatal(p, err)
		}
		defer stream.Close()
		var b bytes.Buffer
		if _, err = b.ReadFrom(stream); err != nil {
			t.Fatal(err)
		}
		return b.String()
	}
	run := func(extra ...string) *syncReport {
		t.Helper()
		var out bytes.Buffer
		args := append([]string{"--url", server.URL, "--tenant", scope.Tenant, "--partner", scope.Partner, "--token-file", token, "--ca-file", ca,
			"--local", local, "--remote", "/team", "--timeout", "1m"}, extra...)
		if err := runSyncContext(ctx, args, &out); err != nil {
			t.Fatalf("sync: %v %s", err, out.String())
		}
		var report syncReport
		if err := json.Unmarshal(out.Bytes(), &report); err != nil {
			t.Fatal(err)
		}
		return &report
	}
	// settle waits until every write so far lies outside the window in
	// which a read must not trust a stamp.
	settle := func() { time.Sleep(syncSettle + 200*time.Millisecond) }
	// unsettled reads the stamp sync recorded for a file and says whether
	// the next run must read the file again: whether the read began less
	// than syncSettle after the file's last write.
	unsettled := func(rel string) bool {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join(local, syncStateName))
		if err != nil {
			t.Fatal(err)
		}
		var st syncState
		if err = json.Unmarshal(raw, &st); err != nil {
			t.Fatal(err)
		}
		s := st.Entries[rel].Local
		if s == nil {
			t.Fatalf("%s has no stamp", rel)
		}
		return s.Mtime >= s.At-int64(syncSettle) || s.Ctime >= s.At-int64(syncSettle)
	}
	count := func(b bool) int {
		if b {
			return 1
		}
		return 0
	}
	expect := func(step string, report *syncReport, hashed, uploaded, downloaded int) {
		t.Helper()
		if report.Result != "synced" || report.Hashed != hashed || len(report.Uploaded) != uploaded || len(report.Downloaded) != downloaded {
			t.Fatalf("%s: want %d read, %d up, %d down; got %d read %+v", step, hashed, uploaded, downloaded, report.Hashed, report)
		}
		t.Logf("%s: %d of %d local files read", step, report.Hashed, report.Unchanged+len(report.Uploaded)+len(report.Downloaded))
	}
	for i := range 12 {
		write(fmt.Sprintf("f%02d.txt", i), strings.Repeat(fmt.Sprintf("file %02d ", i), 100))
	}
	settle()
	expect("first run", run(), 12, 12, 0)
	expect("nothing changed", run(), 0, 0, 0)

	// Same size, modification time set back: only the change time shows
	// the write, and it is enough.
	a := filepath.Join(local, "f00.txt")
	info, err := os.Stat(a)
	if err != nil {
		t.Fatal(err)
	}
	rewritten := strings.Repeat("FILE 00 ", 100)
	write("f00.txt", rewritten)
	if err := os.Chtimes(a, info.ModTime(), info.ModTime()); err != nil {
		t.Fatal(err)
	}
	if after, _ := os.Stat(a); !after.ModTime().Equal(info.ModTime()) || after.Size() != info.Size() {
		t.Fatal("the rewrite did not keep the size and modification time")
	}
	settle()
	report := run()
	expect("rewritten, same size and time", report, 1, 1, 0)
	if report.Uploaded[0].Path != "/f00.txt" || remote("/team/f00.txt") != rewritten {
		t.Fatalf("the rewrite was not uploaded: %+v", report.Uploaded)
	}
	expect("nothing changed", run(), 0, 0, 0)

	// Touched, and replaced by an identical copy (a new inode): read once,
	// nothing to send, then trusted again.
	if err := os.Chtimes(filepath.Join(local, "f01.txt"), time.Now(), time.Now().Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	copyOf, err := os.ReadFile(filepath.Join(local, "f02.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "f02.copy"), copyOf, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(dir, "f02.copy"), filepath.Join(local, "f02.txt")); err != nil {
		t.Fatal(err)
	}
	settle()
	expect("touched and replaced by a copy", run(), 2, 0, 0)
	expect("nothing changed", run(), 0, 0, 0)

	// Written moments before the read: the next run reads it again even
	// though nothing changed, because a coarse clock could hide a second
	// write in the same step; a read that began long enough after the
	// write is trusted.
	write("f03.txt", strings.Repeat("FILE 03 ", 100))
	expect("written just before the read", run(), 1, 1, 0)
	if !unsettled("/f03.txt") {
		t.Fatal("the run read the file more than two seconds after writing it; the window cannot be shown")
	}
	expect("read again inside the window", run(), 1, 0, 0)
	again := unsettled("/f03.txt")
	settle()
	expect("read again until a read begins outside the window", run(), count(again), 0, 0)
	expect("nothing changed", run(), 0, 0, 0)

	// A downloaded file is read once to seal it.
	put := strings.Repeat("remote ", 100)
	if _, _, err := service.AcceptAt(ctx, scope, "seed-"+secure.NewID(), int64(len(put)), secure.Digest([]byte(put)), strings.NewReader(put), custody.UploadTarget{Path: "/team/r.txt"}); err != nil {
		t.Fatal(err)
	}
	expect("download", run(), 0, 0, 1)
	settle()
	expect("downloaded file read once", run(), 1, 0, 0)
	expect("nothing changed", run(), 0, 0, 0)

	// --rehash trusts no stamp.
	expect("--rehash", run("--rehash"), 13, 0, 0)
}

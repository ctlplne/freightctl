//go:build integration

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/rand/v2"
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/api"
	"github.com/ctlplne/freightctl/internal/audit"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/store"
)

// slowLink is a narrow road between sync and a real HTTPS server: every
// byte each way waits its turn at a fixed rate, and it counts the bytes
// that cross, so a test can see how much a run moved and stop a run part
// way through.
type slowLink struct {
	ln       net.Listener
	target   string
	rate     float64
	up, down atomic.Int64
	mu       sync.Mutex
	hook     func()
}

// tight gives a connection small kernel buffers, so neither end can hand a
// whole response to the kernel and finish early: like a real network, each
// side waits for the slow link to take the bytes.
func tight(c net.Conn) {
	if tc, ok := c.(*net.TCPConn); ok {
		tc.SetReadBuffer(16 << 10)
		tc.SetWriteBuffer(16 << 10)
	}
}

type tightListener struct{ net.Listener }

func (l tightListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err == nil {
		tight(c)
	}
	return c, err
}

func newSlowLink(t *testing.T, target string, rate float64) *slowLink {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l := &slowLink{ln: ln, target: target, rate: rate}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			s, err := net.Dial("tcp", target)
			if err != nil {
				c.Close()
				continue
			}
			tight(c)
			tight(s)
			go func() { l.pace(s, c, &l.up); s.Close(); c.Close() }()
			go func() { l.pace(c, s, &l.down); s.Close(); c.Close() }()
		}
	}()
	return l
}

// pace copies src to dst no faster than the link's rate, with no saved-up
// credit: a connection idle for a while does not get to burst.
func (l *slowLink) pace(dst io.Writer, src io.Reader, count *atomic.Int64) {
	buf := make([]byte, 4096)
	var next time.Time
	for {
		n, err := src.Read(buf)
		if n > 0 {
			if _, werr := dst.Write(buf[:n]); werr != nil {
				return
			}
			count.Add(int64(n))
			l.mu.Lock()
			hook := l.hook
			l.mu.Unlock()
			if hook != nil {
				hook()
			}
			if now := time.Now(); next.Before(now) {
				next = now
			}
			next = next.Add(time.Duration(float64(n) / l.rate * float64(time.Second)))
			time.Sleep(time.Until(next))
		}
		if err != nil {
			return
		}
	}
}

func (l *slowLink) watch(hook func()) {
	l.mu.Lock()
	l.hook = hook
	l.mu.Unlock()
}

// TestSyncMovesLargeFilesInPiecesThatSurviveStops runs sync against a real
// HTTPS server on PostgreSQL and custody whose request deadline is
// two seconds, through a 256 KiB/s link, so one 1 MiB request cannot finish
// in time but one 64 KiB piece can. It shows that a file sent or fetched as a
// single request fails there; that the same files move piece by piece with
// exact bytes; that a run stopped part way through is continued by the
// next run, which moves only the missing pieces and reuses the same upload
// ticket; that a ticket for bytes that changed meanwhile is stopped, not
// left open; and that a partial download for a revision no longer wanted
// is removed.
func TestSyncMovesLargeFilesInPiecesThatSurviveStops(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	adminRef, runtimeRef := os.Getenv("FREIGHTCTL_TEST_ADMIN_FILE"), os.Getenv("FREIGHTCTL_TEST_RUNTIME_FILE")
	if adminRef == "" || runtimeRef == "" {
		t.Fatal("real PostgreSQL references required")
	}
	defer func(piece int64) { syncPiece = piece }(syncPiece)
	syncPiece = 64 << 10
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
	service := &custody.Service{DB: db, Disk: disk, MaxFile: 8 << 20, MaxStored: 256 << 20, NamespaceMaxEntries: 1000}
	server := httptest.NewUnstartedServer(api.New(service, &audit.Service{DB: db}))
	// The same kind of deadline serve sets (90 seconds), scaled down so the
	// test link makes it bite.
	server.Config.ReadTimeout, server.Config.WriteTimeout = 2*time.Second, 2*time.Second
	server.Listener = tightListener{server.Listener}
	server.StartTLS()
	t.Cleanup(server.Close)
	ca := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	link := newSlowLink(t, server.Listener.Addr().String(), 256<<10)
	mode := uint32(0o750)
	if _, err = service.PathCommand(ctx, scope, "sync-team", store.PathCommand{Operation: "mkdir", Path: "/team", Mode: &mode}); err != nil {
		t.Fatal(err)
	}
	seed := uint64(1)
	payload := func() []byte {
		seed++
		b := make([]byte, 1<<20+333)
		rand.NewChaCha8([32]byte{byte(seed), 7}).Read(b)
		return b
	}
	put := func(p string, data []byte) {
		t.Helper()
		target := custody.UploadTarget{Path: p}
		if e, err := service.StatPath(ctx, scope, p); err == nil {
			target.ExpectedRevision = &e.Revision
		}
		if _, _, err := service.AcceptAt(ctx, scope, "seed-"+secure.NewID(), int64(len(data)), secure.Digest(data), bytes.NewReader(data), target); err != nil {
			t.Fatal(p, err)
		}
	}
	remote := func(p string) ([]byte, bool) {
		t.Helper()
		_, stream, err := service.DownloadPath(ctx, scope, p)
		if errors.Is(err, store.ErrNotFound) {
			return nil, false
		}
		if err != nil {
			t.Fatal(p, err)
		}
		defer stream.Close()
		b, err := io.ReadAll(stream)
		if err != nil {
			t.Fatal(err)
		}
		return b, true
	}
	local := filepath.Join(dir, "binder")
	if err := os.Mkdir(local, 0o700); err != nil {
		t.Fatal(err)
	}
	write := func(rel string, data []byte) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(local, rel), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	read := func(rel string) ([]byte, bool) {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(local, rel))
		if errors.Is(err, os.ErrNotExist) {
			return nil, false
		}
		if err != nil {
			t.Fatal(err)
		}
		return b, true
	}
	partials := func() []string {
		t.Helper()
		names, err := filepath.Glob(filepath.Join(local, syncPartPrefix+"*"))
		if err != nil {
			t.Fatal(err)
		}
		return names
	}
	state := func() *syncState {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join(local, syncStateName))
		if err != nil {
			t.Fatal(err)
		}
		var s syncState
		if err = json.Unmarshal(raw, &s); err != nil {
			t.Fatal(err)
		}
		return &s
	}
	ticket := func(id string) *custody.UploadView {
		t.Helper()
		v, err := service.UploadStatus(ctx, scope, id)
		if err != nil {
			t.Fatal(id, err)
		}
		return v
	}
	// run syncs once through the slow link. With stopUp or stopDown above
	// zero, it stops the run once that many bytes crossed that way.
	run := func(stopUp, stopDown int64) (*syncReport, int64, int64, error) {
		t.Helper()
		runCtx, stop := context.WithCancel(ctx)
		defer stop()
		up0, down0 := link.up.Load(), link.down.Load()
		link.watch(func() {
			if stopUp > 0 && link.up.Load()-up0 >= stopUp || stopDown > 0 && link.down.Load()-down0 >= stopDown {
				stop()
			}
		})
		defer link.watch(nil)
		var out bytes.Buffer
		err := runSyncContext(runCtx, []string{"--url", "https://" + link.ln.Addr().String(), "--tenant", scope.Tenant, "--partner", scope.Partner,
			"--token-file", token, "--ca-file", ca, "--local", local, "--remote", "/team", "--timeout", "2m"}, &out)
		var report syncReport
		if jerr := json.Unmarshal(out.Bytes(), &report); jerr != nil {
			t.Fatalf("report %q: %v (run: %v)", out.String(), jerr, err)
		}
		return &report, link.up.Load() - up0, link.down.Load() - down0, err
	}
	size := int64(1<<20 + 333)

	// One request per file cannot beat the deadline on this link: the
	// upload is cut, then the download is cut, and nothing is placed.
	syncPiece = 1 << 40
	whole := payload()
	write("whole-up.bin", whole)
	report, _, _, err := run(0, 0)
	if err == nil || report.Result != "failed" || len(report.Uploaded) != 0 {
		t.Fatalf("one-request upload over the slow link: %v %+v", err, report)
	}
	if _, ok := remote("/team/whole-up.bin"); ok {
		t.Fatal("a cut single-request upload was stored")
	}
	t.Logf("one request per upload fails on this link: %v", err)
	wholeDown := payload()
	put("/team/whole-down.bin", wholeDown)
	report, _, _, err = run(0, 0)
	if err == nil || report.Result != "failed" || len(report.Downloaded) != 0 || !strings.Contains(err.Error(), "/whole-down.bin") {
		t.Fatalf("one-request download over the slow link: %v %+v", err, report)
	}
	if _, ok := read("whole-down.bin"); ok {
		t.Fatal("a cut single-request download was placed")
	}
	t.Logf("one request per download fails on this link: %v", err)
	syncPiece = 64 << 10
	// Piece by piece, both move with exact bytes.
	report, up, down, err := run(0, 0)
	if err != nil || report.Result != "synced" || len(report.Uploaded) != 1 || len(report.Downloaded) != 1 {
		t.Fatalf("piece sync: %v %+v", err, report)
	}
	if got, _ := remote("/team/whole-up.bin"); !bytes.Equal(got, whole) {
		t.Fatal("uploaded bytes differ")
	}
	if got, _ := read("whole-down.bin"); !bytes.Equal(got, wholeDown) {
		t.Fatal("downloaded bytes differ")
	}
	if s := state(); len(s.Uploads) != 0 || len(partials()) != 0 {
		t.Fatalf("finished files left tickets or partial files: %+v %v", s.Uploads, partials())
	}
	t.Logf("piece by piece: %d bytes up and %d down for two files of %d bytes", up, down, size)

	// A large file changed here replaces exactly the revision both sides
	// agreed on, piece by piece.
	agreed := state().Entries["/whole-up.bin"].Revision
	newer := payload()
	write("whole-up.bin", newer)
	report, _, _, err = run(0, 0)
	if err != nil || report.Result != "synced" || len(report.Uploaded) != 1 || report.Uploaded[0].Revision <= agreed {
		t.Fatalf("piece replacement: %v %+v", err, report)
	}
	if got, _ := remote("/team/whole-up.bin"); !bytes.Equal(got, newer) {
		t.Fatal("the replacement's bytes differ")
	}

	// A stopped upload continues on the same ticket, sending only what the
	// server lacks.
	resumeUp := payload()
	write("resume-up.bin", resumeUp)
	report, _, _, err = run(512<<10, 0)
	if !errors.Is(err, errSyncStopped) || report.Result != "stopped" {
		t.Fatalf("stopped upload: %v %+v", err, report)
	}
	pending, ok := state().Uploads["/resume-up.bin"]
	if !ok {
		t.Fatal("the stopped upload's ticket was not recorded")
	}
	held := ticket(pending.UploadID)
	if held.State != "open" || held.Offset <= 0 || held.Offset >= size {
		t.Fatalf("stopped ticket: %+v", held)
	}
	report, up, _, err = run(0, 0)
	if err != nil || report.Result != "synced" || len(report.Uploaded) != 1 || report.Uploaded[0].Path != "/resume-up.bin" {
		t.Fatalf("continued upload: %v %+v", err, report)
	}
	if got, _ := remote("/team/resume-up.bin"); !bytes.Equal(got, resumeUp) {
		t.Fatal("continued upload's bytes differ")
	}
	if done := ticket(pending.UploadID); done.State != "completed" || done.FileID != report.Uploaded[0].FileID {
		t.Fatalf("the next run did not finish the same ticket: %+v", done)
	}
	if up >= size*9/10 {
		t.Fatalf("the continued upload resent the file: %d bytes up for %d held of %d", up, held.Offset, size)
	}
	t.Logf("stopped upload: the server held %d of %d bytes; the next run sent %d bytes on the same ticket", held.Offset, size, up)

	// A ticket for bytes that changed while the run was stopped can never
	// finish: the next run stops it and sends the new bytes.
	write("changes.bin", payload())
	if _, _, _, err = run(512<<10, 0); !errors.Is(err, errSyncStopped) {
		t.Fatalf("stopped upload: %v", err)
	}
	stale, ok := state().Uploads["/changes.bin"]
	if !ok {
		t.Fatal("the stopped upload's ticket was not recorded")
	}
	changed := payload()
	write("changes.bin", changed)
	report, _, _, err = run(0, 0)
	if err != nil || report.Result != "synced" || len(report.Uploaded) != 1 {
		t.Fatalf("changed upload: %v %+v", err, report)
	}
	if got, _ := remote("/team/changes.bin"); !bytes.Equal(got, changed) {
		t.Fatal("the changed file's new bytes were not stored")
	}
	if v := ticket(stale.UploadID); v.State != "aborted" {
		t.Fatalf("the stale ticket was left %s", v.State)
	}
	if s := state(); len(s.Uploads) != 0 {
		t.Fatalf("tickets left recorded: %+v", s.Uploads)
	}

	// A stopped download continues its partial file, fetching only the
	// missing pieces, and leaves no partial file behind.
	resumeDown := payload()
	put("/team/resume-down.bin", resumeDown)
	if _, _, _, err = run(0, 512<<10); !errors.Is(err, errSyncStopped) {
		t.Fatalf("stopped download: %v", err)
	}
	if _, ok := read("resume-down.bin"); ok {
		t.Fatal("a stopped download placed its file")
	}
	if len(partials()) != 2 {
		t.Fatalf("stopped download should leave its partial file and journal: %v", partials())
	}
	report, _, down, err = run(0, 0)
	if err != nil || report.Result != "synced" || len(report.Downloaded) != 1 || report.Downloaded[0].Path != "/resume-down.bin" {
		t.Fatalf("continued download: %v %+v", err, report)
	}
	if got, _ := read("resume-down.bin"); !bytes.Equal(got, resumeDown) {
		t.Fatal("continued download's bytes differ")
	}
	if down >= size*9/10 {
		t.Fatalf("the continued download fetched the file again: %d bytes down of %d", down, size)
	}
	if len(partials()) != 0 {
		t.Fatalf("partial files left: %v", partials())
	}
	t.Logf("stopped download: the next run fetched %d bytes of %d", down, size)

	// A partial download for a revision replaced meanwhile is removed once
	// the new revision is in place.
	put("/team/replaced.bin", payload())
	if _, _, _, err = run(0, 512<<10); !errors.Is(err, errSyncStopped) {
		t.Fatalf("stopped download: %v", err)
	}
	old := partials()
	if len(old) != 2 {
		t.Fatalf("stopped download should leave its partial file and journal: %v", old)
	}
	replaced := payload()
	put("/team/replaced.bin", replaced)
	report, _, _, err = run(0, 0)
	if err != nil || report.Result != "synced" || len(report.Downloaded) != 1 {
		t.Fatalf("replaced download: %v %+v", err, report)
	}
	if got, _ := read("replaced.bin"); !bytes.Equal(got, replaced) {
		t.Fatal("the replaced file's new bytes were not placed")
	}
	if left := partials(); len(left) != 0 {
		t.Fatalf("the old revision's partial files were left: %v (were %v)", left, old)
	}
	for _, p := range old {
		if !strings.HasPrefix(filepath.Base(p), syncPartPrefix) {
			t.Fatalf("unexpected partial name %s", p)
		}
	}

	// A replacement stopped part way, then someone else changes the remote
	// file: the next run reports a conflict instead of uploading, and stops
	// the ticket that can no longer finish.
	write("whole-up.bin", payload())
	if _, _, _, err = run(512<<10, 0); !errors.Is(err, errSyncStopped) {
		t.Fatalf("stopped replacement: %v", err)
	}
	unfinished, ok := state().Uploads["/whole-up.bin"]
	if !ok || unfinished.Prior == "new" {
		t.Fatalf("the stopped replacement's ticket was not recorded with its base: %+v", unfinished)
	}
	put("/team/whole-up.bin", payload())
	report, _, _, err = run(0, 0)
	if err != nil || report.Result != "attention" || len(report.Conflicts) != 1 || len(report.Uploaded) != 0 {
		t.Fatalf("conflict after a stopped replacement: %v %+v", err, report)
	}
	if v := ticket(unfinished.UploadID); v.State != "aborted" {
		t.Fatalf("the unusable ticket was left %s", v.State)
	}
	if s := state(); len(s.Uploads) != 0 {
		t.Fatalf("tickets left recorded: %+v", s.Uploads)
	}

	// A file larger than the server stores is reported by name, not sent.
	write("huge.bin", make([]byte, 9<<20))
	report, _, _, err = run(0, 0)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, skip := range report.Skipped {
		found = found || skip == syncSkip{Path: "/huge.bin", Reason: "larger_than_server_limit"}
	}
	if !found || len(state().Uploads) != 0 {
		t.Fatalf("a file over the server's limit: %+v %+v", report.Skipped, state().Uploads)
	}
}

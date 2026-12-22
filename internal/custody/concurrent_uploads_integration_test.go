//go:build integration

package custody_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/store"
)

// halfway is a sender that stops part way: it hands over the first bytes,
// says so, and gives the rest only when released.
type halfway struct {
	first, rest *bytes.Reader
	started     chan struct{}
	release     chan struct{}
	told        bool
}

func newHalfway(data []byte) *halfway {
	return &halfway{first: bytes.NewReader(data[:len(data)/2]), rest: bytes.NewReader(data[len(data)/2:]), started: make(chan struct{}), release: make(chan struct{})}
}

func (h *halfway) Read(p []byte) (int, error) {
	if h.first.Len() > 0 {
		return h.first.Read(p)
	}
	if !h.told {
		h.told = true
		close(h.started)
	}
	<-h.release
	return h.rest.Read(p)
}

// unread is the body of an upload that must be refused before it is read.
type unread struct{}

func (unread) Read([]byte) (int, error) {
	return 0, errors.New("the bytes of an upload without room were read")
}

// One sender on a slow line must not make anyone else wait: not another
// file of the same account, and never another tenant's.
func TestASlowSenderHoldsUpNobody(t *testing.T) {
	f := setup(t)
	small := []byte("a small file from somebody else\n")
	quick := func(t *testing.T, scope store.Scope, name string) {
		t.Helper()
		ctx, cancel := context.WithTimeout(f.ctx, 3*time.Second)
		defer cancel()
		began := time.Now()
		if _, _, err := f.service.AcceptAt(ctx, scope, "quick-"+name, int64(len(small)), secure.Digest(small), bytes.NewReader(small), custody.UploadTarget{Path: "/" + name + ".txt"}); err != nil {
			t.Fatalf("another upload waited %v for the slow sender: %v", time.Since(began).Round(time.Millisecond), err)
		}
	}
	data := bytes.Repeat([]byte("s"), 64<<10)
	for name, slow := range map[string]func(*halfway) error{
		"whole file": func(h *halfway) error {
			_, _, err := f.service.Accept(f.ctx, f.a, "slow-whole", int64(len(data)), secure.Digest(data), h)
			return err
		},
		"file at a path": func(h *halfway) error {
			_, _, err := f.service.AcceptAt(f.ctx, f.a, "slow-path", int64(len(data)), secure.Digest(data), h, custody.UploadTarget{Path: "/slow.bin"})
			return err
		},
		"protocol writer": func(h *halfway) error {
			w, err := f.service.OpenRevisionWriter(f.ctx, f.a, "/written.bin", custody.WriteOptions{Create: true, Truncate: true})
			if err != nil {
				return err
			}
			at, buf := int64(0), make([]byte, 32<<10)
			for at < int64(len(data)) {
				n, err := h.Read(buf)
				if err != nil {
					w.TransferError(err)
					w.Close()
					return err
				}
				if _, err = w.WriteAt(buf[:n], at); err != nil {
					w.TransferError(err)
					w.Close()
					return err
				}
				at += int64(n)
			}
			return w.Close()
		},
		"partner protocol": func(h *halfway) error {
			_, _, err := f.service.ReceiveObject(f.ctx, custody.Name(f.a.Tenant, f.a.Partner, secure.NewID()), 1<<20, func(w io.Writer) error {
				_, err := io.Copy(w, h)
				return err
			})
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHalfway(data)
			release := sync.OnceFunc(func() { close(h.release) })
			defer release()
			done := make(chan error, 1)
			go func() { done <- slow(h) }()
			select {
			case <-h.started:
			case err := <-done:
				t.Fatal("slow sender ended early:", err)
			case <-time.After(10 * time.Second):
				t.Fatal("slow sender never started")
			}
			quick(t, f.c, "tenant-"+secure.NewID()[:8])
			quick(t, f.a, "same-account-"+secure.NewID()[:8])
			release()
			if err := <-done; err != nil {
				t.Fatal("the slow sender's own file:", err)
			}
		})
	}
}

// begin starts slow in the background and waits until it is half way.
func begin(t *testing.T, h *halfway, slow func() error) (finish func() error) {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- slow() }()
	select {
	case <-h.started:
	case err := <-done:
		t.Fatal("slow sender ended early:", err)
	case <-time.After(20 * time.Second):
		t.Fatal("slow sender never started")
	}
	release := sync.OnceFunc(func() { close(h.release) })
	t.Cleanup(release)
	return func() error { release(); return <-done }
}

func arriving(t *testing.T, f *fixture) []string {
	t.Helper()
	names := []string{}
	for _, e := range payloadEntries(t, f.root) {
		if strings.HasPrefix(e.Name(), "recv_") {
			names = append(names, e.Name())
		}
	}
	return names
}

// An upload takes its room when it starts, so uploads that cannot all fit
// are refused before their bytes are sent, and room comes back at once
// when an upload fails.
func TestAnUploadReservesItsRoomBeforeItsBytesArrive(t *testing.T) {
	f := setup(t)
	s := *f.service
	s.MaxFile, s.MaxStored = 2<<20, 3<<20
	data := bytes.Repeat([]byte("r"), 2<<20)
	h := newHalfway(data)
	finish := begin(t, h, func() error {
		_, _, err := s.Accept(f.ctx, f.a, "first", int64(len(data)), secure.Digest(data), h)
		return err
	})
	if len(arriving(t, f)) != 1 {
		t.Fatal("no reserved place for the upload on its way")
	}
	// The second would fit beside the bytes that have arrived so far, but
	// not beside the whole first file. Its body must not even be read.
	if _, _, err := s.Accept(f.ctx, f.c, "second", int64(len(data)), secure.Digest(data), unread{}); !errors.Is(err, custody.ErrCapacity) {
		t.Fatal("two files admitted into room for one:", err)
	}
	if err := finish(); err != nil {
		t.Fatal(err)
	}
	// Wrong bytes: refused, and their place is free again.
	if _, _, err := s.Accept(f.ctx, f.a, "wrong", 1<<20, secure.Digest(data), bytes.NewReader(data[:1<<20])); !errors.Is(err, custody.ErrIntegrity) {
		t.Fatal("wrong bytes accepted", err)
	}
	if left := arriving(t, f); len(left) != 0 {
		t.Fatal("a failed upload kept its place:", left)
	}
	if _, _, err := s.Accept(f.ctx, f.a, "right", 1<<20, secure.Digest(data[:1<<20]), bytes.NewReader(data[:1<<20])); err != nil {
		t.Fatal("the freed place is not usable:", err)
	}
}

// Nothing decided when an upload started counts once its bytes are here:
// the account may have lost access, or another request may have accepted
// the same file already.
func TestAnUploadIsJudgedWhenItsBytesHaveArrived(t *testing.T) {
	f := setup(t)
	data := bytes.Repeat([]byte("j"), 512<<10)
	writer := restrictedIdentity(t, f, []string{"read", "write", "list"}, "/")
	target := custody.UploadTarget{Path: "/late.bin"}
	h := newHalfway(data)
	finish := begin(t, h, func() error {
		_, _, err := f.service.AcceptAt(f.ctx, writer, "late", int64(len(data)), secure.Digest(data), h, target)
		return err
	})
	if _, err := f.admin.Exec(f.ctx, `UPDATE credentials SET revoked_at=clock_timestamp() WHERE token_hash=$1`, writer.TokenHash); err != nil {
		t.Fatal(err)
	}
	if err := finish(); !errors.Is(err, store.ErrUnauthorized) {
		t.Fatal("an account revoked during its upload:", err)
	}
	if _, err := f.service.StatPath(f.ctx, f.a, "/late.bin"); !errors.Is(err, store.ErrNotFound) {
		t.Fatal("a revoked account's upload was published:", err)
	}
	if n := len(payloadEntries(t, f.root)); n != 0 {
		t.Fatalf("%d objects left by a refused upload", n)
	}
	// Two identical requests at once, as after a lost reply and an early
	// retry: one file, and both get it.
	first := newHalfway(data)
	finish = begin(t, first, func() error {
		_, _, err := f.service.Accept(f.ctx, f.a, "twice", int64(len(data)), secure.Digest(data), first)
		return err
	})
	file, replayed, err := f.service.Accept(f.ctx, f.a, "twice", int64(len(data)), secure.Digest(data), io.LimitReader(bytes.NewReader(data), 1<<20))
	if err != nil || replayed {
		t.Fatal("the retry that arrived first:", replayed, err)
	}
	if err = finish(); err != nil {
		t.Fatal("the original request:", err)
	}
	again, replayed, err := f.service.Accept(f.ctx, f.a, "twice", int64(len(data)), secure.Digest(data), bytes.NewReader(data))
	if err != nil || !replayed || again.ID != file.ID {
		t.Fatal("the receipt after both:", replayed, err)
	}
	if n := len(payloadEntries(t, f.root)); n != 1 {
		t.Fatalf("%d objects for one file sent twice at once", n)
	}
}

// A receiver that dies leaves its reserved place behind. The next recount
// clears it, but never one a live receiver still holds, however quiet.
func TestADeadReceiversPlaceIsCleared(t *testing.T) {
	f := setup(t)
	data := bytes.Repeat([]byte("d"), 512<<10)
	old := time.Now().Add(-10 * time.Minute)
	dead := filepath.Join(f.root, "recv_"+custody.Name(f.c.Tenant, f.c.Partner, secure.NewID()))
	fresh := filepath.Join(f.root, "recv_"+custody.Name(f.c.Tenant, f.c.Partner, secure.NewID()))
	for _, p := range []string{dead, fresh} {
		if err := os.WriteFile(p, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chtimes(dead, old, old); err != nil {
		t.Fatal(err)
	}
	h := newHalfway(data)
	finish := begin(t, h, func() error {
		_, _, err := f.service.Accept(f.ctx, f.a, "quiet", int64(len(data)), secure.Digest(data), h)
		return err
	})
	if undecided, err := f.service.Disk.Recount(f.ctx); err != nil || undecided != 1 {
		t.Fatal("undecided", undecided, err)
	}
	if _, err := os.Lstat(dead); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("a dead receiver's place survived the next recount:", err)
	}
	if _, err := os.Lstat(fresh); err != nil {
		t.Fatal("a place written a moment ago was cleared:", err)
	}
	report, err := f.service.Reconcile(f.ctx, f.a)
	if err != nil || report.Counts["receiving"] != 1 {
		t.Fatal("the live upload:", report, err)
	}
	quiet := ""
	for _, name := range arriving(t, f) {
		if strings.Contains(name, f.a.Partner) {
			quiet = filepath.Join(f.root, name)
		}
	}
	if err = os.Chtimes(quiet, old, old); err != nil {
		t.Fatal(err)
	}
	if _, err = f.service.Disk.Recount(f.ctx); err != nil {
		t.Fatal(err)
	}
	if err = finish(); err != nil {
		t.Fatal("a quiet but live upload lost its place:", err)
	}
	// A stray in this partner's own name is reported, as before.
	stray := filepath.Join(f.root, "recv_"+custody.Name(f.a.Tenant, f.a.Partner, secure.NewID()))
	if err = os.WriteFile(stray, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if report, err = f.service.Reconcile(f.ctx, f.a); err != nil || report.Consistent || report.Counts["unreferenced_bytes"] != 1 || report.Counts["receiving"] != 0 {
		t.Fatal("a dead receiver's stray:", report, err)
	}
}

// Protocol uploads name no size, so they reserve more as they grow, and
// while they run others may write the same folder or even the same path.
func TestProtocolWritersGrowAndMeetOthersAtTheirPath(t *testing.T) {
	f := setup(t)
	s := *f.service
	s.MaxFile, s.MaxStored = 48<<20, 50<<20
	open := func(path string, options custody.WriteOptions) *custody.RevisionWriter {
		t.Helper()
		w, err := s.OpenRevisionWriter(f.ctx, f.a, path, options)
		if err != nil {
			t.Fatal(path, err)
		}
		return w
	}
	put := func(w *custody.RevisionWriter, data []byte, at int64) error {
		for len(data) > 0 {
			n, err := w.WriteAt(data[:min(len(data), 256<<10)], at)
			if err != nil {
				return err
			}
			data, at = data[n:], at+int64(n)
		}
		return nil
	}
	long := bytes.Repeat([]byte("long protocol upload "), (20<<20)/21)
	w := open("/long.bin", custody.WriteOptions{Create: true, Truncate: true})
	if err := put(w, long, 0); err != nil {
		t.Fatal("past the first reservation:", err)
	}
	// Room for two more 20 MiB files does not exist: the second must fail
	// as it grows, not when it opens.
	second := open("/second.bin", custody.WriteOptions{Create: true, Truncate: true})
	if err := put(second, long, 0); !errors.Is(err, custody.ErrCapacity) {
		t.Fatal("grew past the quota:", err)
	}
	second.Close()
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if entry, err := s.StatPath(f.ctx, f.a, "/long.bin"); err != nil || entry.Size != int64(len(long)) {
		t.Fatal(entry, err)
	}
	s.MaxStored = 200 << 20
	// Two clients replace the same file: each close publishes a revision.
	// One that appends to what it opened refuses to build on another's.
	replace := custody.WriteOptions{Create: true, Truncate: true}
	one, two := open("/both.txt", replace), open("/both.txt", replace)
	appended := func() *custody.RevisionWriter {
		if err := put(one, []byte("one"), 0); err != nil {
			t.Fatal(err)
		}
		if err := one.Close(); err != nil {
			t.Fatal(err)
		}
		return open("/both.txt", custody.WriteOptions{Append: true})
	}()
	if err := put(two, []byte("two"), 0); err != nil {
		t.Fatal(err)
	}
	if err := two.Close(); err != nil {
		t.Fatal("the later close of two replacements:", err)
	}
	if err := put(appended, []byte("+"), 0); err != nil {
		t.Fatal(err)
	}
	if err := appended.Close(); !errors.Is(err, store.ErrRevision) {
		t.Fatal("an append built on another client's bytes:", err)
	}
	entry, err := s.StatPath(f.ctx, f.a, "/both.txt")
	if err != nil || entry.Revision != 2 || entry.Size != 3 {
		t.Fatal(entry, err)
	}
	// An exclusive create loses to a file that appeared meanwhile.
	exclusive := open("/new.txt", custody.WriteOptions{Create: true, Exclusive: true})
	quick := open("/new.txt", replace)
	for _, w := range []*custody.RevisionWriter{quick, exclusive} {
		if err := put(w, []byte("x"), 0); err != nil {
			t.Fatal(err)
		}
	}
	if err := quick.Close(); err != nil {
		t.Fatal(err)
	}
	if err := exclusive.Close(); !errors.Is(err, store.ErrExists) {
		t.Fatal("an exclusive create replaced a file:", err)
	}
	if left := arriving(t, f); len(left) != 0 {
		t.Fatal("finished writers kept places:", left)
	}
}

// A piece of a resumable upload arrives in a reserved place of its own. A
// piece that is cut off, is too long, or no longer belongs when it is here
// gives that place back and changes nothing; the right one joins the upload.
func TestAPieceThatDoesNotArriveLeavesNothing(t *testing.T) {
	f := setup(t)
	s := *f.service
	s.MaxFile, s.MaxStored = 4<<20, 8<<20
	content := bytes.Repeat([]byte("settlement;"), 100_000)
	created, err := s.CreateUpload(f.ctx, f.a, "pieces", custody.CreateUpload{Path: "/pieces.txt", Size: int64(len(content)), SHA256: secure.Digest(content)})
	if err != nil {
		t.Fatal(err)
	}
	id, half := created.Upload.ID, int64(512<<10)
	nothingLeft := func(when string) {
		t.Helper()
		if left := arriving(t, f); len(left) != 0 {
			t.Fatalf("%s: %v", when, left)
		}
		if u, err := s.UploadStatus(f.ctx, f.a, id); err != nil || u.Offset != 0 || u.State != "open" {
			t.Fatalf("%s: the upload changed: %+v %v", when, u, err)
		}
	}
	broken := errors.New("line broke")
	if p, err := s.ReceivePiece(f.ctx, f.a, half, io.MultiReader(bytes.NewReader(content[:half/2]), failing{broken})); p != nil || !errors.Is(err, broken) {
		t.Fatal("a broken line:", p, err)
	}
	nothingLeft("a broken line")
	if p, err := s.ReceivePiece(f.ctx, f.a, half, bytes.NewReader(content[:half+1])); p != nil || !errors.Is(err, custody.ErrInput) {
		t.Fatal("a piece longer than allowed:", p, err)
	}
	nothingLeft("a piece longer than allowed")
	// What arrived before the line ended is offered, never added by itself.
	cut, err := s.ReceivePiece(f.ctx, f.a, half, io.MultiReader(bytes.NewReader(content[:half/2]), failing{io.ErrUnexpectedEOF}))
	if !errors.Is(err, io.ErrUnexpectedEOF) || cut == nil || cut.Size != half/2 || cut.SHA256 != secure.Digest(content[:half/2]) {
		t.Fatal("a piece cut short:", cut, err)
	}
	cut.Discard()
	nothingLeft("a piece cut short")
	misplaced, err := s.ReceivePiece(f.ctx, f.a, half, bytes.NewReader(content[half:2*half]))
	if err != nil {
		t.Fatal(err)
	}
	if len(arriving(t, f)) != 1 {
		t.Fatal("the piece has no place of its own")
	}
	if _, err = s.AppendPiece(f.ctx, f.a, id, "misplaced", half, misplaced, false); !errors.Is(err, store.ErrRevision) {
		t.Fatal("a piece at the wrong place:", err)
	}
	nothingLeft("a piece at the wrong place")

	for offset := int64(0); offset < int64(len(content)); offset += half {
		part := content[offset:min(offset+half, int64(len(content)))]
		p, err := s.ReceivePiece(f.ctx, f.a, int64(len(part)), bytes.NewReader(part))
		if err != nil {
			t.Fatal(err)
		}
		if _, err = s.AppendPiece(f.ctx, f.a, id, "piece-"+strconv.FormatInt(offset, 10), offset, p, false); err != nil {
			t.Fatal(err)
		}
	}
	done, err := s.CompleteUpload(f.ctx, f.a, id, "pieces-complete")
	if err != nil || done.File == nil {
		t.Fatal("completing:", err)
	}
	_, data, err := s.Download(f.ctx, f.a, done.File.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer data.Close()
	if got, err := io.ReadAll(data); err != nil || !bytes.Equal(got, content) {
		t.Fatal("the assembled file differs", len(got), err)
	}
}

type failing struct{ err error }

func (f failing) Read([]byte) (int, error) { return 0, f.err }

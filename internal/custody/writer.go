package custody

import (
	"context"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"sort"
	"sync"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/ctlplne/freightctl/internal/vpath"
)

type WriteOptions struct {
	Create, Truncate, Exclusive, Append bool
	Mode                                *uint32
	Modified                            *time.Time
}
type span struct{ start, end int64 }

// writerRoom is what a protocol upload reserves of the quota when it opens,
// before anyone knows how long the file will be: little, because many can be
// open at once and some never send a byte. A longer file reserves more as it
// grows, twice as much each time.
const writerRoom int64 = 1 << 20

// writerRecheck is how old a writer's last look at its account may be. Its
// bytes only reach a private file until Close checks everything again, so
// between two looks a revoked account gains nothing.
const writerRecheck = time.Second

// RevisionWriter receives one file over a protocol that names no length in
// advance. Like every incoming object, its bytes arrive with no lock and no
// transaction held, at the client's pace. Only an explicit successful Close
// may seal and publish it, after checking the account and the destination
// again. A transport must call TransferError before cleanup Close when a
// client disconnects with the handle open.
type RevisionWriter struct {
	mu                 sync.Mutex
	service            *Service
	ctx                context.Context
	scope              store.Scope
	actor              string
	authorityRevision  int64
	admin              bool
	checked            time.Time
	in                 *incoming
	key, path          string
	options            WriteOptions
	target             UploadTarget
	file               store.File
	old                *store.PathEntry
	end                int64
	coverage           []span
	appendOnly, closed bool
	failure            error
}

func (s *Service) OpenRevisionWriter(ctx context.Context, scope store.Scope, virtual string, options WriteOptions) (*RevisionWriter, error) {
	canonical, err := vpath.Canonical(virtual)
	if err != nil || canonical == "/" || vpath.ControlPath(canonical) {
		return nil, vpath.ErrPath
	}
	if options.Mode != nil && *options.Mode > 0777 || options.Exclusive && !options.Create || options.Append && options.Truncate || s.MaxFile < 1 {
		return nil, ErrInput
	}
	admission, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	t, err := s.DB.Begin(admission, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(context.WithoutCancel(ctx))
	w := &RevisionWriter{service: s, ctx: ctx, scope: scope, actor: t.Actor, authorityRevision: t.AuthorityRevision, admin: t.Has("admin"), checked: time.Now(),
		path: canonical, options: options, target: UploadTarget{Path: canonical, Mode: options.Mode, Modified: options.Modified}, appendOnly: options.Append}
	if w.old, err = w.destination(admission, t); err != nil {
		return nil, err
	}
	room := min(writerRoom, s.MaxFile)
	var previous *store.File
	var original *os.File
	if w.old != nil && !options.Truncate {
		if err = t.FileAvailable(admission, w.old.FileID); err != nil {
			return nil, err
		}
		if previous, err = t.File(admission, w.old.FileID); err != nil {
			return nil, err
		}
		if previous.Size > s.MaxFile {
			return nil, ErrCapacity
		}
		if original, err = s.Disk.VerifiedContext(admission, Name(scope.Tenant, scope.Partner, previous.ID), previous.Size, previous.SHA256); err != nil {
			return nil, err
		}
		defer original.Close()
		room = max(room, previous.Size)
	}
	if err = t.Reauthorize(admission); err != nil {
		return nil, err
	}
	id := secure.NewID()
	w.file, w.key = store.File{ID: id, Policy: "integrity-only-v1"}, "sftp-"+id
	if _, err = t.Tx.Exec(admission, `SELECT pg_advisory_xact_lock(721815034)`); err != nil {
		return nil, err
	}
	w.in, err = s.Disk.reserve(Name(scope.Tenant, scope.Partner, id), room, s.MaxStored)
	// The room is taken; the locks can go.
	_ = t.Tx.Rollback(context.WithoutCancel(ctx))
	if err != nil {
		return nil, err
	}
	if original != nil {
		n, err := io.CopyBuffer(w.in.data, contextReader{ctx: ctx, reader: original}, make([]byte, 32<<10))
		if err == nil && n != previous.Size {
			err = ErrIntegrity
		}
		if err != nil {
			w.in.discard()
			return nil, storageFull(err)
		}
		w.end = n
		if n > 0 {
			w.coverage = []span{{0, n}}
		}
	}
	return w, nil
}

// destination checks, when a writer opens and again when it closes, that the
// account may put this file where it asked. It takes the folder lock of t.
func (w *RevisionWriter) destination(ctx context.Context, t *store.Transaction) (*store.PathEntry, error) {
	if t.Actor != w.actor || t.AuthorityRevision != w.authorityRevision {
		return nil, store.ErrUnauthorized
	}
	if err := t.Require("write"); err != nil {
		return nil, err
	}
	if err := t.NamespaceLock(ctx); err != nil {
		return nil, err
	}
	actual, err := vpath.Resolve(t.Root, w.path)
	if err != nil {
		return nil, err
	}
	if err = t.ParentWritable(ctx, actual); err != nil {
		return nil, err
	}
	old, err := t.Entry(ctx, actual)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return nil, err
	}
	if old == nil {
		if !w.options.Create {
			return nil, store.ErrNotFound
		}
		w.target.ExpectedRevision = nil
		return nil, nil
	}
	if old.Kind != "file" {
		return nil, store.ErrState
	}
	if w.options.Exclusive {
		return nil, store.ErrExists
	}
	if err = t.EntryMode(old, 2); err != nil {
		return nil, err
	}
	if w.target.Mode != nil && old.Owner != t.Actor && !t.Has("admin") {
		return nil, store.ErrForbidden
	}
	revision := old.Revision
	w.target.ExpectedRevision = &revision
	return old, nil
}

func (w *RevisionWriter) fail(err error) error {
	err = storageFull(err)
	if w.failure == nil {
		w.failure = err
	}
	return err
}

// current opens a short transaction proving the account is still the one
// that opened the writer, unchanged, and may still write.
func (w *RevisionWriter) current() (*store.Transaction, error) {
	if err := w.ctx.Err(); err != nil {
		return nil, err
	}
	t, err := w.service.DB.Begin(w.ctx, w.scope)
	if err != nil {
		return nil, err
	}
	if t.Actor != w.actor || t.AuthorityRevision != w.authorityRevision {
		err = store.ErrUnauthorized
	} else {
		err = t.Require("write")
	}
	if err != nil {
		t.Tx.Rollback(context.WithoutCancel(w.ctx))
		return nil, err
	}
	w.checked = time.Now()
	return t, nil
}

func (w *RevisionWriter) authority() error {
	if err := w.ctx.Err(); err != nil || time.Since(w.checked) < writerRecheck {
		return err
	}
	t, err := w.current()
	if err != nil {
		return err
	}
	return t.Tx.Rollback(w.ctx)
}

// room makes sure the quota holds a place for the file up to end.
func (w *RevisionWriter) room(end int64) error {
	if end <= w.in.bound {
		return nil
	}
	unlock, err := w.service.DB.CustodyLock(w.ctx)
	if err != nil {
		return err
	}
	defer unlock()
	// Double it, so a long file asks only a few times; near a full quota
	// take a little, and in the end only what this write needs.
	for _, want := range []int64{2 * w.in.bound, end + 1<<20, end} {
		if err = w.in.grow(min(w.service.MaxFile, max(end, want)), w.service.MaxStored); !errors.Is(err, ErrCapacity) {
			break
		}
	}
	return err
}
func (w *RevisionWriter) WriteAt(p []byte, offset int64) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return 0, os.ErrClosed
	}
	if w.failure != nil {
		return 0, w.failure
	}
	if err := w.authority(); err != nil {
		return 0, w.fail(err)
	}
	if w.appendOnly {
		offset = w.end
	}
	if offset < 0 || len(p) > 256<<10 || int64(len(p)) > w.service.MaxFile || offset > w.service.MaxFile-int64(len(p)) {
		return 0, w.fail(ErrInput)
	}
	if len(p) == 0 {
		return 0, nil
	}
	spans := append(append([]span{}, w.coverage...), span{offset, offset + int64(len(p))})
	sort.Slice(spans, func(i, j int) bool { return spans[i].start < spans[j].start })
	merged := make([]span, 0, len(spans))
	for _, s := range spans {
		if len(merged) > 0 && s.start <= merged[len(merged)-1].end {
			if s.end > merged[len(merged)-1].end {
				merged[len(merged)-1].end = s.end
			}
		} else {
			merged = append(merged, s)
		}
	}
	if len(merged) > 1024 {
		return 0, w.fail(store.ErrLimit)
	}
	if err := w.room(offset + int64(len(p))); err != nil {
		return 0, w.fail(err)
	}
	n, err := w.in.data.WriteAt(p, offset)
	if err != nil {
		return n, w.fail(err)
	}
	if n != len(p) {
		return n, w.fail(io.ErrShortWrite)
	}
	w.coverage = merged
	if end := offset + int64(n); end > w.end {
		w.end = end
	}
	return n, nil
}
func (w *RevisionWriter) TransferError(err error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if !w.closed {
		if err == nil {
			err = io.ErrUnexpectedEOF
		}
		w.fail(err)
	}
}
func (w *RevisionWriter) SetAttributes(size *int64, mode *uint32, modified *time.Time) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return os.ErrClosed
	}
	if w.failure != nil {
		return w.failure
	}
	t, err := w.current()
	if err != nil {
		return w.fail(err)
	}
	err, admin := t.Require("manage_paths"), t.Has("admin")
	t.Tx.Rollback(w.ctx)
	if err != nil {
		return err
	}
	if w.old != nil && w.old.Owner != w.actor && !admin {
		return store.ErrForbidden
	}
	if mode != nil {
		if *mode > 0777 {
			return ErrInput
		}
		value := *mode
		w.target.Mode = &value
	}
	if modified != nil {
		value := modified.UTC().Truncate(time.Microsecond)
		w.target.Modified = &value
	}
	if size != nil {
		if *size < 0 || *size > w.end {
			return ErrInput
		}
		// The file keeps its reserved length; only what counts gets shorter.
		spans := w.coverage[:0]
		for _, s := range w.coverage {
			if s.start >= *size {
				continue
			}
			if s.end > *size {
				s.end = *size
			}
			spans = append(spans, s)
		}
		w.coverage = spans
		w.end = *size
	}
	return nil
}
func (w *RevisionWriter) Stat() (*store.PathEntry, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return nil, os.ErrClosed
	}
	t, err := w.current()
	if err != nil {
		return nil, err
	}
	err = t.Require("list")
	t.Tx.Rollback(w.ctx)
	if err != nil {
		return nil, err
	}
	e := store.PathEntry{Path: w.path, Kind: "file", Owner: w.actor, Mode: 0640, Size: w.end, Modified: time.Now().UTC()}
	if w.old != nil {
		e = *w.old
		e.Path = w.path
		e.Size = w.end
	}
	if w.target.Mode != nil {
		e.Mode = *w.target.Mode
	}
	if w.target.Modified != nil {
		e.Modified = *w.target.Modified
	}
	return &e, nil
}
func (w *RevisionWriter) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return w.failure
	}
	w.closed = true
	defer w.in.discard()
	if w.failure != nil {
		return w.failure
	}
	if err := w.ctx.Err(); err != nil {
		return w.fail(err)
	}
	if w.end > 0 && (len(w.coverage) != 1 || w.coverage[0].start != 0 || w.coverage[0].end != w.end) {
		return w.fail(ErrIntegrity)
	}
	if _, err := w.in.data.Seek(0, io.SeekStart); err != nil {
		return w.fail(err)
	}
	h := secure.NewDigest()
	n, err := io.CopyBuffer(h, contextReader{ctx: w.ctx, reader: io.LimitReader(w.in.data, w.end)}, make([]byte, 32<<10))
	if err != nil {
		return w.fail(err)
	}
	if n != w.end {
		return w.fail(ErrIntegrity)
	}
	w.file.Size, w.file.SHA256 = w.end, hex.EncodeToString(h.Sum(nil))
	if err = w.in.settle(w.end); err != nil {
		return w.fail(err)
	}
	if err = w.commit(); err != nil {
		return w.fail(err)
	}
	return nil
}

// commit publishes the received file in one transaction that checks the
// account and the destination as they are now. Another file may have been
// put at the path while this one arrived. A writer that replaces the whole
// file replaces that one too; one that kept earlier bytes, or expected none,
// must find exactly what it opened.
func (w *RevisionWriter) commit() error {
	t, err := w.service.DB.Begin(w.ctx, w.scope)
	if err != nil {
		return err
	}
	defer t.Tx.Rollback(context.WithoutCancel(w.ctx))
	old, err := w.destination(w.ctx, t)
	if err != nil {
		return err
	}
	if !w.options.Truncate && ((old == nil) != (w.old == nil) || old != nil && old.Revision != w.old.Revision) {
		return store.ErrRevision
	}
	if _, err = t.Tx.Exec(w.ctx, `SELECT pg_advisory_xact_lock(721815034)`); err != nil {
		return err
	}
	if err = t.ConfigureIntakeFile(w.ctx, &w.file); err != nil {
		return err
	}
	if err = w.in.publish(w.file.Size, w.file.SHA256); err != nil {
		return err
	}
	meaning := pathMeaning(w.file.Size, w.file.SHA256, w.path, &w.target)
	if err = t.Accept(w.ctx, w.key, meaning, &w.file); err != nil {
		return err
	}
	command := targetCommand(&w.target, w.file.ID)
	held, err := t.BindIntake(w.ctx, &w.file, w.service.Disk.Identity(), &command)
	if err != nil {
		return err
	}
	if !held {
		if _, err = t.ApplyPathCommand(w.ctx, w.key, command, w.service.NamespaceMaxEntries); err != nil {
			return err
		}
	}
	if err = t.Reauthorize(w.ctx); err != nil {
		return err
	}
	w.in.keep() // a commit whose answer is lost may still have happened
	return t.Tx.Commit(w.ctx)
}

// RevisionReader rechecks current key/account/mount/mode authority for each
// bounded read from the verified immutable descriptor.
type RevisionReader struct {
	mu               sync.Mutex
	service          *Service
	ctx              context.Context
	scope            store.Scope
	file             *store.File
	data             *os.File
	closed           bool
	exchangeID       string
	integrityReport  *store.ExchangeIntegrityCommand
	shareID          string
	shareRetrieval   string
	packageID        string
	packageRetrieval string
}

func (s *Service) OpenRevisionReader(ctx context.Context, scope store.Scope, virtual string) (*RevisionReader, error) {
	_, reader, err := s.OpenPathReader(ctx, scope, virtual)
	return reader, err
}

func (s *Service) OpenFileReader(ctx context.Context, scope store.Scope, id string) (*store.File, *RevisionReader, error) {
	file, data, err := s.Download(ctx, scope, id)
	if err != nil {
		return nil, nil, err
	}
	return file, &RevisionReader{service: s, ctx: ctx, scope: scope, file: file, data: data}, nil
}

func (s *Service) OpenPathReader(ctx context.Context, scope store.Scope, virtual string) (*store.File, *RevisionReader, error) {
	file, data, err := s.DownloadPath(ctx, scope, virtual)
	if err != nil {
		return nil, nil, err
	}
	return file, &RevisionReader{service: s, ctx: ctx, scope: scope, file: file, data: data}, nil
}
func (r *RevisionReader) ReadAt(p []byte, offset int64) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return 0, os.ErrClosed
	}
	if len(p) > 256<<10 || offset < 0 {
		return 0, ErrInput
	}
	readContext := r.ctx
	if r.exchangeID != "" {
		var cancel context.CancelFunc
		readContext, cancel = context.WithTimeout(r.ctx, 10*time.Second)
		defer cancel()
	}
	t, err := r.service.DB.Begin(readContext, r.scope)
	if err != nil {
		return 0, err
	}
	defer t.Tx.Rollback(readContext)
	if err = t.Require("read"); err != nil {
		return 0, err
	}
	if r.exchangeID != "" {
		err = r.checkExchangeRead(readContext, t)
	} else {
		err = t.FileAccessible(readContext, r.file.ID)
	}
	if err == nil && r.shareID != "" {
		// A recalled, locked or expired link stops at the next bounded read.
		err = t.ShareReadable(readContext, r.shareID, r.shareRetrieval)
	}
	if err == nil && r.packageID != "" {
		// So does a recalled, locked or expired package, or one whose
		// approver's authority changed.
		err = t.PackageReadable(readContext, r.packageID, r.packageRetrieval)
	}
	if err != nil {
		return 0, err
	}
	if r.exchangeID == "" {
		if err = t.Reauthorize(readContext); err != nil {
			return 0, err
		}
	}
	if err = readContext.Err(); err != nil {
		return 0, err
	}
	// Hold the authorization transaction until this bounded read finishes.
	n, err := r.data.ReadAt(p, offset)
	if err != nil && err != io.EOF {
		return n, err
	}
	if commitErr := t.Tx.Commit(readContext); commitErr != nil {
		return 0, commitErr
	}
	return n, err
}
func (r *RevisionReader) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return nil
	}
	r.closed = true
	return r.data.Close()
}

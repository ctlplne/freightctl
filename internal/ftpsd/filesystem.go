package ftpsd

import (
	"errors"
	"io"
	"os"
	"path"
	"strings"
	"sync"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/ctlplne/freightctl/internal/vpath"
	ftp "github.com/fclairamb/ftpserverlib"
	"github.com/spf13/afero"
)

type filesystem struct {
	driver  *sessionDriver
	scope   store.Scope
	actor   string
	context ftp.ClientContext
	mu      sync.Mutex
	closed  bool
	open    map[*transfer]struct{}
	// AS3 route folders as this session sees them (see sessionAS3).
	as3       []as3View
	as3Inside bool
}

// storageReply answers a storage refusal with the reply RFC 959 assigns
// it: 452 (insufficient storage space in system) when the server's disk is
// full, a temporary condition the partner retries after space is freed, and
// 552 (exceeded storage allocation) when freightctl's configured quota is
// used up.
type storageReply struct {
	code int
	text string
}

func (e storageReply) Error() string     { return e.text }
func (e storageReply) FTPReplyCode() int { return e.code }

func publicError(err error) error {
	if err == nil || errors.Is(err, io.EOF) {
		return err
	}
	switch {
	case errors.Is(err, custody.ErrStorageFull):
		return storageReply{code: 452, text: "insufficient storage space in system; nothing past the last confirmed position was kept; retry after space is freed"}
	case store.IsDatabaseFull(err):
		return storageReply{code: 452, text: "insufficient storage space in system: the freightctl database is full and the file was not accepted; retry after space is freed"}
	case store.IsDatabaseUnreachable(err):
		return storageReply{code: 451, text: "requested action aborted: the freightctl database is unavailable, so nothing more was recorded; retry when it is back"}
	case errors.Is(err, custody.ErrFileLimit):
		return storageReply{code: 552, text: "the file is larger than the largest this server takes"}
	case errors.Is(err, custody.ErrCapacity):
		return storageReply{code: 552, text: "exceeded storage allocation"}
	case errors.Is(err, store.ErrNotFound):
		return os.ErrNotExist
	case errors.Is(err, store.ErrUnauthorized), errors.Is(err, store.ErrForbidden), errors.Is(err, os.ErrPermission):
		return os.ErrPermission
	case errors.Is(err, store.ErrExists):
		return os.ErrExist
	default:
		return errSession
	}
}
func virtual(name string) error {
	_, err := vpath.Canonical(name)
	if err != nil || vpath.ControlPath(name) {
		return os.ErrPermission
	}
	return nil
}
func (f *filesystem) failure(err error) error {
	if errors.Is(err, store.ErrUnauthorized) || errors.Is(err, store.ErrForbidden) || errors.Is(err, custody.ErrStorageIdentity) {
		f.driver.cancel()
		_ = f.driver.listener.Close()
	}
	return publicError(err)
}
func (f *filesystem) Name() string { return "freightctl-custody" }

// Transfers and listings use the explicit bounded extensions below. No afero
// host filesystem, fallback file handle or arbitrary host path is exposed.
func (*filesystem) Create(string) (afero.File, error) { return nil, os.ErrPermission }
func (*filesystem) Open(string) (afero.File, error)   { return nil, os.ErrPermission }
func (*filesystem) OpenFile(string, int, os.FileMode) (afero.File, error) {
	return nil, os.ErrPermission
}
func (*filesystem) MkdirAll(string, os.FileMode) error         { return os.ErrPermission }
func (*filesystem) RemoveAll(string) error                     { return os.ErrPermission }
func (*filesystem) Chown(string, int, int) error               { return os.ErrPermission }
func (*filesystem) Chmod(string, os.FileMode) error            { return os.ErrPermission }
func (*filesystem) Chtimes(string, time.Time, time.Time) error { return os.ErrPermission }

func (f *filesystem) Stat(name string) (os.FileInfo, error) {
	if id, control := uploadTicket(name); control {
		if id != "" {
			u, err := f.driver.server.custody.UploadStatus(f.driver.ctx, f.scope, id)
			if err != nil {
				return nil, f.failure(err)
			}
			return entryInfo{store.PathEntry{ID: u.ID, Path: name, Kind: "file", Mode: 0600, Size: u.Offset, Modified: u.Modified, Revision: u.Revision}}, nil
		}
		if name != "/.freightctl" && name != "/.freightctl/uploads" {
			return nil, os.ErrPermission
		}
		t, err := f.driver.server.custody.DB.Begin(f.driver.ctx, f.scope)
		if err != nil {
			return nil, f.failure(err)
		}
		defer t.Tx.Rollback(f.driver.ctx)
		if err = t.Require("write"); err == nil {
			err = t.Reauthorize(f.driver.ctx)
		}
		if err == nil {
			err = t.Tx.Commit(f.driver.ctx)
		}
		if err != nil {
			return nil, f.failure(err)
		}
		return entryInfo{store.PathEntry{Path: name, Kind: "dir", Mode: 0700, Modified: time.Unix(0, 0).UTC()}}, nil
	}
	if err := virtual(name); err != nil {
		return nil, err
	}
	e, err := f.driver.server.custody.StatPath(f.driver.ctx, f.scope, name)
	if err != nil {
		return nil, f.failure(err)
	}
	return entryInfo{*e}, nil
}
func (f *filesystem) ReadDir(name string) ([]os.FileInfo, error) {
	if err := virtual(name); err != nil {
		return nil, err
	}
	var out []os.FileInfo
	after := ""
	for {
		page, err := f.driver.server.custody.ListPath(f.driver.ctx, f.scope, name, after, 100)
		if err != nil {
			return nil, f.failure(err)
		}
		if len(out)+len(page.Entries) > f.driver.server.options.ListLimit {
			return nil, errSession
		}
		for _, e := range page.Entries {
			out = append(out, entryInfo{e})
		}
		if page.Next == "" {
			return out, nil
		}
		if page.Next == after {
			return nil, errSession
		}
		after = page.Next
	}
}
func (f *filesystem) command(c store.PathCommand) error {
	if err := virtual(c.Path); err != nil {
		return err
	}
	if f.as3Owned(c.Path) || (c.Target != "" && f.as3Owned(c.Target)) {
		return os.ErrPermission
	}
	if c.Target != "" {
		if err := virtual(c.Target); err != nil {
			return err
		}
	}
	if c.Operation != "mkdir" {
		e, err := f.driver.server.custody.StatPath(f.driver.ctx, f.scope, c.Path)
		if err != nil {
			return f.failure(err)
		}
		c.ExpectedRevision = &e.Revision
	}
	_, err := f.driver.server.custody.PathCommand(f.driver.ctx, f.scope, "ftps-"+secure.NewID(), c)
	return f.failure(err)
}
func (f *filesystem) Mkdir(name string, mode os.FileMode) error {
	m := uint32(mode.Perm())
	return f.command(store.PathCommand{Operation: "mkdir", Path: name, Mode: &m})
}
func (f *filesystem) Remove(name string) error {
	return f.command(store.PathCommand{Operation: "remove", Path: name})
}
func (f *filesystem) RemoveDir(name string) error {
	return f.command(store.PathCommand{Operation: "rmdir", Path: name})
}
func (f *filesystem) Rename(old, next string) error {
	if id, control := uploadTicket(old); control {
		if id == "" || virtual(next) != nil {
			return os.ErrPermission
		}
		u, err := f.driver.server.custody.UploadStatus(f.driver.ctx, f.scope, id)
		if err != nil {
			return f.failure(err)
		}
		if next != u.Path || f.as3Owned(next) {
			return os.ErrPermission
		}
		// This historical opaque key is shared with the SFTP ticket writer.
		// Reusing it recovers the same completion, never a second file revision.
		_, err = f.driver.server.custody.CompleteUpload(f.driver.ctx, f.scope, id, "sftp-complete-"+id)
		return f.failure(err)
	}
	return f.command(store.PathCommand{Operation: "rename", Path: old, Target: next})
}

func uploadTicket(name string) (string, bool) {
	canonical, err := vpath.Canonical(name)
	if err != nil {
		return "", false
	}
	if !vpath.ControlPath(canonical) {
		return "", false
	}
	const prefix = "/.freightctl/uploads/"
	if strings.HasPrefix(canonical, prefix) {
		id := strings.TrimPrefix(canonical, prefix)
		if store.ValidID(id) {
			return id, true
		}
	}
	return "", true
}

func (f *filesystem) GetHandle(name string, flags int, offset int64) (ftp.FileTransfer, error) {
	id, ticket := uploadTicket(name)
	if ticket {
		state, ok := f.context.(ftp.ClientContextExtensionTransferType)
		if id == "" || flags == os.O_RDONLY || !ok || state.GetTransferType() != ftp.TransferTypeBinary {
			return nil, os.ErrPermission
		}
	} else {
		if err := virtual(name); err != nil {
			return nil, err
		}
	}
	if offset < 0 || offset > f.driver.server.custody.MaxFile {
		return nil, errSession
	}
	if flags != os.O_RDONLY && flags != os.O_WRONLY|os.O_CREATE && flags != os.O_WRONLY|os.O_CREATE|os.O_TRUNC && flags != os.O_WRONLY|os.O_CREATE|os.O_APPEND {
		return nil, os.ErrPermission
	}
	var route *as3View
	if flags != os.O_RDONLY && !ticket {
		if route = f.as3Route(name); route != nil {
			// One whole message per STOR: binary, from byte zero, over TLS.
			state, ok := f.context.(ftp.ClientContextExtensionTransferType)
			if f.driver.plain || offset != 0 || flags&os.O_APPEND != 0 || !ok || state.GetTransferType() != ftp.TransferTypeBinary {
				return nil, os.ErrPermission
			}
		} else if f.as3Protected(name) {
			return nil, os.ErrPermission
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed || len(f.open) >= 2 {
		return nil, errSession
	}
	t := &transfer{fs: f}
	if route != nil {
		leave, err := f.driver.server.openUpload(f.scope.Tenant, f.actor)
		if err != nil {
			return nil, err
		}
		held := f.driver.server.as3.Hold()
		t.leave = func() { held.Release(); leave() }
		t.as3 = &as3Upload{view: route, held: held}
		f.open[t] = struct{}{}
		return t, nil
	}
	if flags == os.O_RDONLY {
		file, reader, err := f.driver.server.custody.OpenPathReader(f.driver.ctx, f.scope, name)
		if err != nil {
			return nil, f.failure(err)
		}
		t.reader, t.size = reader, file.Size
	} else {
		leave, err := f.driver.server.openUpload(f.scope.Tenant, f.actor)
		if err != nil {
			return nil, err
		}
		var w transferWriter
		options := custody.WriteOptions{Create: true, Truncate: flags&os.O_TRUNC != 0, Append: flags&os.O_APPEND != 0}
		if ticket {
			u, e := f.driver.server.custody.WritableUploadStatus(f.driver.ctx, f.scope, id)
			if e != nil {
				err = e
			} else if flags&os.O_APPEND == 0 && offset != u.Offset {
				err = os.ErrPermission
			} else {
				w, err = f.driver.server.custody.OpenUploadWriter(f.driver.ctx, f.scope, id, options)
			}
		} else {
			w, err = f.driver.server.custody.OpenRevisionWriter(f.driver.ctx, f.scope, name, options)
		}
		if err != nil {
			leave()
			return nil, f.failure(err)
		}
		t.writer, t.leave = w, leave
		t.ticket = ticket
		if flags&os.O_APPEND != 0 || ticket {
			e, err := w.Stat()
			if err != nil {
				w.TransferError(err)
				_ = w.Close()
				leave()
				return nil, f.failure(err)
			}
			t.offset, t.size = e.Size, e.Size
		}
	}
	f.open[t] = struct{}{}
	return t, nil
}
func (f *filesystem) abort() {
	f.mu.Lock()
	f.closed = true
	var open []*transfer
	for t := range f.open {
		open = append(open, t)
	}
	f.mu.Unlock()
	for _, t := range open {
		t.TransferError(io.ErrUnexpectedEOF)
		_ = t.Close()
	}
}

type entryInfo struct{ entry store.PathEntry }

func (e entryInfo) Name() string { return path.Base(e.entry.Path) }
func (e entryInfo) Size() int64  { return e.entry.Size }
func (e entryInfo) Mode() os.FileMode {
	m := os.FileMode(e.entry.Mode)
	if e.entry.Kind == "dir" {
		m |= os.ModeDir
	}
	return m
}
func (e entryInfo) ModTime() time.Time { return e.entry.Modified }
func (e entryInfo) IsDir() bool        { return e.entry.Kind == "dir" }
func (e entryInfo) Sys() any           { return nil }

type transferWriter interface {
	io.WriterAt
	io.Closer
	Stat() (*store.PathEntry, error)
	TransferError(error)
}

type transfer struct {
	fs           *filesystem
	mu           sync.Mutex
	reader       *custody.RevisionReader
	writer       transferWriter
	ticket       bool
	as3          *as3Upload
	offset, size int64
	closed       bool
	failure      error
	leave        func() // gives an upload's place back, exactly once
}

func (t *transfer) Read(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed || t.reader == nil {
		return 0, os.ErrPermission
	}
	if len(p) > 256<<10 {
		p = p[:256<<10]
	}
	n, err := t.reader.ReadAt(p, t.offset)
	t.offset += int64(n)
	return n, t.fs.failure(err)
}
func (t *transfer) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed || (t.writer == nil && t.as3 == nil) {
		return 0, os.ErrPermission
	}
	if t.as3 != nil {
		n, err := t.as3.WriteAt(p, t.offset)
		t.offset += int64(n)
		t.size = t.offset
		if err != nil && t.failure == nil {
			t.failure = err
		}
		return n, err
	}
	n, err := t.writer.WriteAt(p, t.offset)
	t.offset += int64(n)
	if t.offset > t.size {
		t.size = t.offset
	}
	return n, t.fs.failure(err)
}
func (t *transfer) Seek(offset int64, whence int) (int64, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return 0, os.ErrClosed
	}
	base := int64(0)
	switch whence {
	case io.SeekStart:
	case io.SeekCurrent:
		base = t.offset
	case io.SeekEnd:
		base = t.size
	default:
		return 0, t.badSeek()
	}
	if offset < -base || (offset > 0 && base > int64(^uint64(0)>>1)-offset) {
		return 0, t.badSeek()
	}
	next := base + offset
	if (t.ticket || t.as3 != nil) && next != t.offset {
		return 0, t.badSeek()
	}
	if next < 0 || (t.reader != nil && next > t.size) || (t.writer != nil && next > t.fs.driver.server.custody.MaxFile) {
		return 0, t.badSeek()
	}
	t.offset = next
	return next, nil
}
func (t *transfer) badSeek() error {
	if t.writer != nil {
		t.writer.TransferError(errSession)
	}
	if t.failure == nil || t.as3 == nil {
		t.failure = errSession
	}
	return errSession
}
func (t *transfer) TransferError(err error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return
	}
	if err == nil {
		err = io.ErrUnexpectedEOF
	}
	t.failure = err
	if t.writer != nil {
		t.writer.TransferError(err)
	}
}
func (t *transfer) Close() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return publicError(t.failure)
	}
	t.closed = true
	if t.as3 != nil {
		return t.closeAS3()
	}
	var err error
	if t.reader != nil {
		err = t.reader.Close()
	}
	if t.writer != nil {
		if t.fs.driver.ctx.Err() != nil {
			t.writer.TransferError(t.fs.driver.ctx.Err())
		}
		err = t.writer.Close()
		t.leave()
	}
	t.fs.mu.Lock()
	delete(t.fs.open, t)
	t.fs.mu.Unlock()
	if err != nil {
		t.failure = err
	}
	return t.fs.failure(t.failure)
}

// closeAS3 verifies the whole message before anything is stored. The
// partner sees 226 only after the payload, record and receipt are durable;
// any refusal leaves nothing behind.
func (t *transfer) closeAS3() error {
	defer func() {
		t.leave()
		t.fs.mu.Lock()
		delete(t.fs.open, t)
		t.fs.mu.Unlock()
	}()
	data := t.as3.data
	t.as3.data = nil
	defer secure.Clear(data)
	if t.failure != nil {
		var reply storageReply
		if AS3RefusalReason(t.failure) != "" || errors.As(t.failure, &reply) {
			return t.failure
		}
		return errSession
	}
	if err := t.fs.driver.ctx.Err(); err != nil {
		t.failure = err
		return errSession
	}
	server := t.fs.driver.server
	m, err := parseAS3(data, t.as3.view.route, server.custody.MaxFile, time.Now())
	if err == nil {
		err = server.storeAS3(t.fs.driver.ctx, t.fs.scope, t.as3.view.dir, m)
	}
	if err != nil {
		t.failure = err
		if errors.Is(err, store.ErrUnauthorized) || errors.Is(err, store.ErrForbidden) {
			return t.fs.failure(err)
		}
	}
	return err
}

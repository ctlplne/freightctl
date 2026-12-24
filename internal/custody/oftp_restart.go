package custody

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/ctlplne/freightctl/internal/protectedfs"
	"github.com/ctlplne/freightctl/internal/store"
)

// OFTP2 restart (RFC 5024 §1.5.4, §4.3.3): an unstructured or text
// virtual file is received into a durable partial object beside custody,
// named after the virtual file. If the session breaks, the octets that were
// synced to disk stay there, and when the partner calls again with the same
// delivery note and asks to restart, freightctl answers with the whole 1K
// blocks it holds (never more than asked) and appends the rest. Only when
// the whole file has arrived and its counts match is it sealed and accepted
// like any other: a partial is never published.
//
// Like a parcel delivered in two trips: the first trip's boxes are already
// stacked in the back room with a note of how many were counted in; the
// driver is told where to start, and the parcel goes on the shelf only when
// it is complete.

const (
	oftpPartialSuffix = ".oftp-restart"
	oftpSyncedSuffix  = ".oftp-restart-synced"
	oftpSyncEvery     = 1 << 20
)

func (d *Disk) openPrivate(name string, create bool) (*os.File, error) {
	f, err := d.root().OpenFile(name, os.O_RDWR, 0)
	if errors.Is(err, fs.ErrNotExist) && create {
		if uncounted(name) {
			return protectedfs.CreateAt(d.root(), name)
		}
		return d.create(name, 0, unlimited, nil)
	}
	if err != nil {
		return nil, err
	}
	if err = protectedfs.ValidateFile(f); err != nil {
		f.Close()
		return nil, ErrIntegrity
	}
	return f, nil
}

// synced reads how many octets of the partial were synced to disk; a
// missing or damaged note counts as none.
func (d *Disk) synced(name string) int64 {
	f, err := d.openPrivate(name+oftpSyncedSuffix, false)
	if err != nil {
		return 0
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 32))
	if err != nil {
		return 0
	}
	n, err := strconv.ParseInt(string(b), 10, 64)
	if err != nil || n < 0 {
		return 0
	}
	return n
}

// recordSynced syncs the partial, then writes and syncs the note.
func (d *Disk) recordSynced(name string, partial *os.File, n int64) error {
	if err := partial.Sync(); err != nil {
		return err
	}
	note, err := d.openPrivate(name+oftpSyncedSuffix, true)
	if err != nil {
		return err
	}
	defer note.Close()
	v := strconv.FormatInt(n, 10)
	if err = note.Truncate(0); err != nil {
		return err
	}
	if _, err = note.WriteAt([]byte(v), 0); err != nil {
		return err
	}
	if err = note.Sync(); err != nil {
		return err
	}
	return d.sync()
}

func (d *Disk) removePartial(name string) {
	_ = d.unlink(name+oftpPartialSuffix, name+oftpSyncedSuffix)
	_ = d.sync()
}

func oftpRestartable(b store.OFTPInboundBinding) bool {
	return b.Compression == "" && b.Security == "" && (b.Format == "U" || b.Format == "T")
}

// OFTPRestartPoint answers a partner's restart request for one virtual
// file: the whole 1K blocks durably held from an earlier attempt, at most
// requested (0 starts over and discards any partial). The partial is cut
// back to that point.
func (s *Service) OFTPRestartPoint(ctx context.Context, scope store.Scope, b store.OFTPInboundBinding, requested int64) (int64, error) {
	if s.Disk == nil || requested < 0 || !oftpRestartable(b) {
		return 0, ErrInput
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	name := Name(scope.Tenant, scope.Partner, store.OFTPInboundFileID(scope, b.Key()))
	partial, err := s.Disk.openPrivate(name+oftpPartialSuffix, false)
	if errors.Is(err, fs.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	defer partial.Close()
	st, err := partial.Stat()
	if err != nil {
		return 0, err
	}
	counted := st.Size()
	held := min(counted, s.Disk.synced(name)) / 1024
	point := min(requested, held)
	if point == 0 {
		partial.Close()
		s.Disk.removePartial(name)
		return 0, nil
	}
	if err = partial.Truncate(point * 1024); err != nil {
		return 0, err
	}
	if err = s.Disk.grew(partial, &counted); err != nil {
		return 0, err
	}
	return point, s.Disk.recordSynced(name, partial, point*1024)
}

// syncingWriter appends to the partial, and records the synced length and
// counts the bytes toward the quota every MiB.
type syncingWriter struct {
	s       *Service
	name    string
	f       *os.File
	written int64
	last    int64
	counted int64
	room    int64 // how far the quota has room for the partial
}

func (w *syncingWriter) Write(p []byte) (n int, err error) {
	if end := w.written + int64(len(p)); end > w.room {
		if w.room, err = w.s.partialRoom(w.name, end, w.counted); err != nil {
			return 0, err
		}
	}
	n, err = w.f.Write(p)
	w.written += int64(n)
	if err = storageFull(err); err == nil && w.written-w.last >= oftpSyncEvery {
		if err = storageFull(w.s.Disk.recordSynced(w.name, w.f, w.written)); err == nil {
			w.last = w.written
			err = w.s.Disk.grew(w.f, &w.counted)
		}
	}
	return n, err
}

// StageOFTPRestartableFile receives an unstructured or text virtual file
// whose first offset octets are already held (offset is what
// OFTPRestartPoint answered, in octets). The rest is appended to the
// durable partial; a broken session keeps what was synced. After the last
// octet and matching counts the whole partial is staged, sealed and
// checked exactly like a file received in one go, and the partial removed.
func (s *Service) StageOFTPRestartableFile(ctx context.Context, scope store.Scope, actor string, b store.OFTPInboundBinding, offset, bound int64, data io.Reader, finish func() error) (*OFTPStaged, error) {
	if !validOFTPInboundBinding(b, actor) || !oftpRestartable(b) || s.Disk == nil || offset < 0 || offset%1024 != 0 || bound < 1 || bound > s.MaxFile || offset > bound {
		return nil, ErrInput
	}
	name := Name(scope.Tenant, scope.Partner, store.OFTPInboundFileID(scope, b.Key()))
	partial, err := s.Disk.openPrivate(name+oftpPartialSuffix, offset == 0)
	if err != nil {
		return nil, err
	}
	defer partial.Close()
	st, err := partial.Stat()
	if err != nil {
		return nil, err
	}
	w := &syncingWriter{s: s, name: name, f: partial, written: offset, last: offset, counted: st.Size()}
	if offset == 0 && st.Size() != 0 {
		// A fresh start over an old partial: begin again.
		if err = partial.Truncate(0); err != nil {
			return nil, err
		}
	} else if st.Size() != offset {
		return nil, ErrIntegrity
	}
	if _, err = partial.Seek(offset, io.SeekStart); err != nil {
		return nil, err
	}
	n, err := io.Copy(w, io.LimitReader(data, bound-offset+1))
	if failed := s.Disk.grew(partial, &w.counted); err == nil {
		err = failed
	}
	if err == nil && offset+n > bound {
		partial.Close()
		s.Disk.removePartial(name)
		return nil, ErrFileLimit
	}
	if noRoom(err) {
		partial.Close()
		s.Disk.removePartial(name)
		return nil, err
	}
	if err != nil {
		// Keep what arrived for a restart; only synced octets will count.
		_ = s.Disk.recordSynced(name, partial, w.written)
		return nil, err
	}
	if err = finish(); err != nil {
		// The counts disagree or the session failed at the end: the file is
		// refused, so its partial goes.
		partial.Close()
		s.Disk.removePartial(name)
		return nil, err
	}
	if err = s.Disk.recordSynced(name, partial, w.written); err != nil {
		return nil, err
	}
	if _, err = partial.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	staged, err := s.StageOFTPEnvelopedFile(ctx, scope, actor, b, nil, bound, partial, func() error { return nil })
	if err == nil || noRoom(err) {
		partial.Close()
		s.Disk.removePartial(name)
	}
	return staged, err
}

// OFTPRoom says whether a virtual file announced with about size octets
// would fit now, beyond what an earlier attempt left here: ErrCapacity, or a
// kind of it, if not. So a partner hears no before it has sent everything.
func (s *Service) OFTPRoom(scope store.Scope, b store.OFTPInboundBinding, size int64) error {
	if s.Disk == nil {
		return ErrInput
	}
	name := Name(scope.Tenant, scope.Partner, store.OFTPInboundFileID(scope, b.Key()))
	if oftpRestartable(b) {
		size -= s.Disk.synced(name)
	}
	return s.Disk.Capacity(name, max(min(size, s.MaxFile), 1), s.MaxStored)
}

// SweepOFTPPartials removes this tenant and partner's restart partials
// (and their notes) untouched for longer than maxAge: transfers the
// partner abandoned. It returns how many partials it removed. A transfer
// still in progress touches its partial at least every MiB.
func (s *Service) SweepOFTPPartials(ctx context.Context, scope store.Scope, maxAge time.Duration) (int, error) {
	if s.Disk == nil || maxAge < time.Hour {
		return 0, ErrInput
	}
	dir, err := s.Disk.root().Open(".")
	if err != nil {
		return 0, err
	}
	defer dir.Close()
	prefix := scope.Tenant + "_" + scope.Partner + "_"
	removed := 0
	for {
		if err = ctx.Err(); err != nil {
			return removed, err
		}
		entries, readErr := dir.ReadDir(128)
		for _, e := range entries {
			name := e.Name()
			if !strings.HasPrefix(name, prefix) || !strings.HasSuffix(name, oftpPartialSuffix) || !validName(strings.TrimSuffix(name, oftpPartialSuffix)) {
				continue
			}
			info, err := e.Info()
			if err != nil || !info.Mode().IsRegular() || time.Since(info.ModTime()) < maxAge {
				continue
			}
			s.Disk.removePartial(strings.TrimSuffix(name, oftpPartialSuffix))
			removed++
		}
		if errors.Is(readErr, io.EOF) || len(entries) == 0 {
			return removed, nil
		}
		if readErr != nil {
			return removed, readErr
		}
	}
}

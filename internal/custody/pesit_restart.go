package custody

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strings"
	"time"

	"github.com/ctlplne/freightctl/internal/store"
)

// PeSIT restart (PeSIT E 3.7 m, 4.4.16): a transfer's records go into a
// durable partial object beside custody, named after the transfer
// (requester, server, file name, transfer number). At every checkpoint
// (SYN) the partial is synced and a note records the checkpoint, the bytes
// and the records it covers, before the requester hears ACK(SYN). If the
// connection breaks, a restarted transfer (CREATE with PI 15 = 1) is told to
// resume after the last noted checkpoint (ACK(WRITE) PI 18) and the partial
// is cut back to it. Only when the whole file has arrived and its counts
// match is the partial sealed and accepted like any other file: a partial
// is never published.
//
// Like the parcel delivered in several trips: the boxes counted in at each
// signed slip stay stacked in the back room; on the next trip the driver
// is told which slip to continue after.

const (
	pesitPartialSuffix = ".pesit-restart"
	pesitSyncedSuffix  = ".pesit-restart-synced"
)

// PeSITPartial is one transfer being received into its durable partial.
type PeSITPartial struct {
	s       *Service
	name    string
	f       *os.File
	bound   int64
	written int64
	counted int64 // of written, toward the storage quota
	room    int64 // how far the quota has room for the partial
	refused bool  // for lack of room: nothing of it is kept
	// Point, Bytes and Articles are what the last checkpoint made durable.
	Point    uint32
	Bytes    int64
	Articles int64
}

// readPeSITNote reads "point bytes articles"; a missing or damaged note is
// no checkpoint.
func (d *Disk) readPeSITNote(name string) (uint32, int64, int64) {
	f, err := d.openPrivate(name+pesitSyncedSuffix, false)
	if err != nil {
		return 0, 0, 0
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 64))
	if err != nil {
		return 0, 0, 0
	}
	var point uint32
	var bytes, articles int64
	if n, err := fmt.Sscanf(string(b), "%d %d %d", &point, &bytes, &articles); err != nil || n != 3 || bytes < 0 || articles < 0 || articles > bytes ||
		(point == 0) != (bytes == 0) {
		return 0, 0, 0
	}
	return point, bytes, articles
}

func (d *Disk) writePeSITNote(name string, partial *os.File, point uint32, bytes, articles int64) error {
	if err := partial.Sync(); err != nil {
		return err
	}
	note, err := d.openPrivate(name+pesitSyncedSuffix, true)
	if err != nil {
		return err
	}
	defer note.Close()
	if err = note.Truncate(0); err != nil {
		return err
	}
	if _, err = note.WriteAt([]byte(fmt.Sprintf("%d %d %d", point, bytes, articles)), 0); err != nil {
		return err
	}
	if err = note.Sync(); err != nil {
		return err
	}
	return d.sync()
}

func (d *Disk) removePeSITPartial(name string) {
	_ = d.unlink(name+pesitPartialSuffix, name+pesitSyncedSuffix)
	_ = d.sync()
}

// OpenPeSITPartial opens the transfer's partial. With resume (a restarted
// transfer) it is cut back to its last checkpoint and that checkpoint is
// returned; otherwise any old partial is discarded and it starts empty.
func (s *Service) OpenPeSITPartial(ctx context.Context, scope store.Scope, actor string, b store.PeSITInboundBinding, resume bool) (*PeSITPartial, error) {
	if !validPeSITInboundBinding(b, actor) || s.Disk == nil {
		return nil, ErrInput
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	name := Name(scope.Tenant, scope.Partner, store.PeSITInboundFileID(scope, b.RestartKey()))
	p := &PeSITPartial{s: s, name: name, bound: s.MaxFile}
	if resume {
		p.Point, p.Bytes, p.Articles = s.Disk.readPeSITNote(name)
	}
	if p.Point == 0 {
		s.Disk.removePeSITPartial(name)
		p.Bytes, p.Articles = 0, 0
	}
	if err := s.Disk.Capacity(name, 1, s.MaxStored); err != nil {
		return nil, err
	}
	f, err := s.Disk.openPrivate(name+pesitPartialSuffix, p.Point == 0)
	if errors.Is(err, fs.ErrNotExist) {
		// A note without its partial: start over.
		s.Disk.removePeSITPartial(name)
		p.Point, p.Bytes, p.Articles = 0, 0, 0
		f, err = s.Disk.openPrivate(name+pesitPartialSuffix, true)
	}
	if err != nil {
		return nil, err
	}
	st, err := f.Stat()
	if err == nil && st.Size() < p.Bytes {
		err = ErrIntegrity
	}
	if err == nil {
		p.counted = st.Size()
		err = f.Truncate(p.Bytes)
	}
	if err == nil {
		err = s.Disk.grew(f, &p.counted)
	}
	if err == nil {
		_, err = f.Seek(p.Bytes, io.SeekStart)
	}
	if err != nil {
		f.Close()
		return nil, err
	}
	p.f, p.written = f, p.Bytes
	return p, nil
}

// Write appends one record's bytes; past the limit for one file is
// ErrFileLimit, no room left in the storage ErrCapacity.
func (p *PeSITPartial) Write(b []byte) (err error) {
	defer func() { p.refused = p.refused || noRoom(err) }()
	end := p.written + int64(len(b))
	if end > p.bound {
		return ErrFileLimit
	}
	if end > p.room {
		if p.room, err = p.s.partialRoom(p.name, end, p.counted); err != nil {
			return err
		}
	}
	n, err := p.f.Write(b)
	p.written += int64(n)
	return storageFull(err)
}

// Checkpoint makes everything written so far durable and notes it as
// checkpoint point covering articles records.
func (p *PeSITPartial) Checkpoint(point uint32, articles int64) (err error) {
	defer func() { p.refused = p.refused || noRoom(err) }()
	if point == 0 || articles < p.Articles || articles > p.written {
		return ErrInput
	}
	if err := p.s.Disk.writePeSITNote(p.name, p.f, point, p.written, articles); err != nil {
		return storageFull(err)
	}
	if err := p.s.Disk.grew(p.f, &p.counted); err != nil {
		return err
	}
	p.Point, p.Bytes, p.Articles = point, p.written, articles
	return nil
}

// Rewind cuts the partial back to its last checkpoint.
func (p *PeSITPartial) Rewind() error {
	if err := p.f.Truncate(p.Bytes); err != nil {
		return err
	}
	if err := p.s.Disk.grew(p.f, &p.counted); err != nil {
		return err
	}
	if _, err := p.f.Seek(p.Bytes, io.SeekStart); err != nil {
		return err
	}
	p.written = p.Bytes
	return nil
}

// Seal stages the complete partial into the file's sealed object (exactly
// as a file received in one go) and removes the partial.
func (p *PeSITPartial) Seal(ctx context.Context, scope store.Scope, actor string, b store.PeSITInboundBinding) (staged *PeSITStaged, err error) {
	defer func() { p.refused = p.refused || noRoom(err) }()
	if err := p.f.Sync(); err != nil {
		return nil, storageFull(err)
	}
	if err := p.s.Disk.grew(p.f, &p.counted); err != nil {
		return nil, err
	}
	if _, err := p.f.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	staged, err = p.s.StagePeSITFile(ctx, scope, actor, b, p.s.MaxFile, p.f)
	if err == nil {
		p.f.Close()
		p.s.Disk.removePeSITPartial(p.name)
	}
	return staged, err
}

// Close leaves the partial for a restart (only what a checkpoint noted
// counts), unless there was no room for the transfer; Discard removes it.
func (p *PeSITPartial) Close() {
	_ = p.s.Disk.grew(p.f, &p.counted)
	p.f.Close()
	if p.refused {
		p.s.Disk.removePeSITPartial(p.name)
	}
}

func (p *PeSITPartial) Discard() {
	p.Close()
	p.s.Disk.removePeSITPartial(p.name)
}

// PeSITRoom says whether a transfer announced with about size bytes would fit
// now, beyond what its last checkpoint holds: ErrCapacity, or a kind of it,
// if not.
func (s *Service) PeSITRoom(scope store.Scope, b store.PeSITInboundBinding, size int64) error {
	if s.Disk == nil {
		return ErrInput
	}
	name := Name(scope.Tenant, scope.Partner, store.PeSITInboundFileID(scope, b.RestartKey()))
	_, held, _ := s.Disk.readPeSITNote(name)
	return s.Disk.Capacity(name, max(min(size-held, s.MaxFile), 1), s.MaxStored)
}

// SweepPeSITPartials removes this tenant and partner's PeSIT partials
// untouched for longer than maxAge: transfers the partner abandoned.
func (s *Service) SweepPeSITPartials(ctx context.Context, scope store.Scope, maxAge time.Duration) (int, error) {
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
			if !strings.HasPrefix(name, prefix) || !strings.HasSuffix(name, pesitPartialSuffix) || !validName(strings.TrimSuffix(name, pesitPartialSuffix)) {
				continue
			}
			info, err := e.Info()
			if err != nil || !info.Mode().IsRegular() || time.Since(info.ModTime()) < maxAge {
				continue
			}
			s.Disk.removePeSITPartial(strings.TrimSuffix(name, pesitPartialSuffix))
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

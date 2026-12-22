// Package custody persists immutable, service-named bytes before SQL acceptance.
package custody

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/durablefs"
	"github.com/ctlplne/freightctl/internal/protectedfs"
)

var ErrIntegrity = errors.New("file length or SHA-256 does not match")
var ErrCapacity = errors.New("custody quota reached; reconcile retained bytes or increase configured capacity")

type Disk struct {
	handle   atomic.Pointer[os.Root]
	path     string
	reopen   sync.Mutex
	identity string
}

// root is the current handle on the storage directory. It changes only when
// heal reopens a stale handle onto the same storage identity.
func (d *Disk) root() *os.Root { return d.handle.Load() }

// ErrStorageStale means the storage directory's handle went stale (mounted
// storage was remounted, failed over or restored on the server). The
// operation failed; freightctl reopened the directory by its path and found
// the same storage identity, so a retry can succeed.
var ErrStorageStale = errors.New("custody storage handle went stale and was reopened; retry the operation")

// heal turns a stale-handle error into ErrStorageStale after reopening the
// storage directory by path and checking it is still the same storage. Any
// other failure is treated the same way when the storage path no longer
// names the directory the handle holds: a server that keeps a deleted
// directory alive (NFS-Ganesha's cache, or a local filesystem) answers
// through the old handle with "not found", or with I/O errors for objects
// it still caches, rather than "stale". If the directory now holds other
// storage (or none), the error says so and the old handle stays: nothing is
// ever written to storage with another identity.
func (d *Disk) heal(err *error) {
	if *err == nil {
		return
	}
	// A full filesystem is not a stale handle: name it and leave the handle.
	if noSpace(*err) {
		*err = storageFull(*err)
		return
	}
	if d.path == "" {
		return
	}
	d.reopen.Lock()
	defer d.reopen.Unlock()
	cause := *err
	stale := staleHandle(cause)
	// A network filesystem client may still resolve the storage path from
	// its lookup cache (on Linux NFS until the parent's attribute cache
	// expires, acdirmax); until then the replacement is not visible here and
	// the error is returned as it is.
	r, openErr := os.OpenRoot(d.path)
	if !stale {
		switch {
		case openErr == nil && sameDirectory(d.root(), r):
			r.Close()
			return
		case openErr != nil && !errors.Is(openErr, fs.ErrNotExist) && !staleHandle(openErr):
			return
		}
	}
	if openErr != nil {
		*err = fmt.Errorf("%w (%v; reopening failed: %v)", ErrStorageStale, cause, openErr)
		return
	}
	id, idErr := verifiedRoot(r)
	if idErr != nil || id != d.identity {
		r.Close()
		*err = fmt.Errorf("%w: the storage path now holds other or no custody storage (%v)", ErrStorageIdentity, cause)
		return
	}
	if old := d.handle.Swap(r); old != nil {
		old.Close()
	}
	*err = fmt.Errorf("%w (%v)", ErrStorageStale, cause)
}

// sameDirectory reports that two handles hold the same directory. A held
// handle that can no longer be examined is not the same.
func sameDirectory(held, opened *os.Root) bool {
	a, err := held.Stat(".")
	if err != nil {
		return false
	}
	b, err := opened.Stat(".")
	return err == nil && os.SameFile(a, b)
}

func Open(path string) (*Disk, error) {
	if err := protectedfs.EnsureDirectory(path); err != nil {
		return nil, err
	}
	return openDisk(path, true)
}

func OpenExisting(path string) (*Disk, error) { return openDisk(path, false) }
func openDisk(path string, initialize bool) (*Disk, error) {
	if err := checkMount(path); err != nil {
		return nil, err
	}
	r, err := os.OpenRoot(path)
	if err != nil {
		return nil, err
	}
	if err = validateRoot(r); err != nil {
		r.Close()
		return nil, err
	}
	var id string
	if initialize {
		id, err = initializeIdentity(r)
	} else {
		id, err = readIdentity(r)
	}
	if err != nil {
		r.Close()
		return nil, err
	}
	d := &Disk{path: path, identity: id}
	d.handle.Store(r)
	return d, nil
}

func validateRoot(r *os.Root) error {
	f, err := r.Open(".")
	if err != nil {
		return err
	}
	defer f.Close()
	if err = protectedfs.ValidateDirectory(f); err != nil {
		return errors.Join(errors.New("storage root must be private to the runtime identity"), err)
	}
	return nil
}

func verifiedRoot(r *os.Root) (string, error) {
	if err := validateRoot(r); err != nil {
		return "", err
	}
	return readIdentity(r)
}

func (d *Disk) Close() error { return d.root().Close() }

// Caller holds the database custody lock. Retained orphans count against capacity.
func (d *Disk) Capacity(incoming, maximum int64) (err error) {
	defer d.heal(&err)
	if err := d.CheckIdentity(); err != nil {
		return err
	}
	f, err := d.root().Open(".")
	if err != nil {
		return err
	}
	defer f.Close()
	remaining := maximum - incoming
	if remaining < 0 {
		return ErrCapacity
	}
	count, now := 0, time.Now()
	for {
		entries, err := f.ReadDir(128)
		if err != nil && err != io.EOF {
			return err
		}
		for _, e := range entries {
			if e.Name() == StorageIdentityName {
				continue
			}
			count++
			if count >= MaxObjects {
				return ErrCapacity
			}
			st, err := e.Info()
			if err != nil {
				return err
			}
			if !st.Mode().IsRegular() {
				return errors.New("unexpected non-file in custody root")
			}
			// A dead receiver's file holds bytes nobody will finish.
			if d.abandoned(st, now) {
				if err = d.root().Remove(e.Name()); err != nil && !errors.Is(err, fs.ErrNotExist) {
					return err
				}
				count--
				continue
			}
			if st.Size() > remaining {
				return ErrCapacity
			}
			remaining -= st.Size()
		}
		if err == io.EOF {
			return nil
		}
	}
}

// MaxObjects is the custody root's object ceiling; Capacity refuses new
// bytes at it.
const MaxObjects = 10000

// Usage reports stored bytes and objects under the same bounds Capacity
// enforces. It reads directory metadata only, never file contents, and stops
// counting one past MaxObjects.
func (d *Disk) Usage() (bytes, objects int64, err error) {
	defer d.heal(&err)
	if err = d.CheckIdentity(); err != nil {
		return 0, 0, err
	}
	f, err := d.root().Open(".")
	if err != nil {
		return 0, 0, err
	}
	defer f.Close()
	for {
		entries, readErr := f.ReadDir(128)
		if readErr != nil && readErr != io.EOF {
			return 0, 0, readErr
		}
		for _, e := range entries {
			if e.Name() == StorageIdentityName {
				continue
			}
			st, err := e.Info()
			if err != nil {
				return 0, 0, err
			}
			if !st.Mode().IsRegular() {
				return 0, 0, errors.New("unexpected non-file in custody root")
			}
			objects++
			bytes += st.Size()
			if objects > MaxObjects {
				return bytes, objects, nil
			}
		}
		if readErr == io.EOF {
			return bytes, objects, nil
		}
	}
}
func (d *Disk) sync() error { return syncRoot(d.root()) }
func syncRoot(r *os.Root) error {
	f, err := r.Open(".")
	if err != nil {
		return err
	}
	err = durablefs.SyncDirectory(f)
	return errors.Join(err, f.Close())
}
func Name(tenant, partner, id string) string { return tenant + "_" + partner + "_" + id }
func validName(name string) bool {
	if len(name) != 110 {
		return false
	}
	parts := strings.Split(name, "_")
	if len(parts) != 3 {
		return false
	}
	for _, p := range parts {
		if len(p) != 36 {
			return false
		}
		for i, c := range p {
			if i == 8 || i == 13 || i == 18 || i == 23 {
				if c != '-' {
					return false
				}
			} else if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
				return false
			}
		}
	}
	return true
}
func (d *Disk) Stage(name string, src io.Reader, size int64, digest string) (err error) {
	return d.stage(name, src, size, digest, false)
}
func (d *Disk) stage(name string, src io.Reader, size int64, digest string, retainInterrupted bool) (err error) {
	defer d.heal(&err)
	if !validName(name) || size < 0 || size == int64(^uint64(0)>>1) {
		return errors.New("invalid custody identity or length")
	}
	f, err := protectedfs.CreateAt(d.root(), name)
	if err != nil {
		return err
	}
	finished := false
	defer func() {
		_ = f.Close()
		if !finished && !retainInterrupted {
			_ = d.root().Remove(name)
			_ = d.sync()
		}
	}()
	h := secure.NewDigest()
	buf := make([]byte, 32*1024)
	n, err := io.CopyBuffer(io.MultiWriter(f, h), io.LimitReader(src, size+1), buf)
	if err != nil {
		return err
	}
	if n != size || hex.EncodeToString(h.Sum(nil)) != digest {
		return ErrIntegrity
	}
	if err = d.sealObject(f, name, size, digest); err != nil {
		return err
	}
	finished = true
	return nil
}
func (d *Disk) Verified(name string, size int64, digest string) (*os.File, error) {
	return d.VerifiedContext(context.Background(), name, size, digest)
}

type contextReader struct {
	ctx    context.Context
	reader io.Reader
}

func (r contextReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.reader.Read(p)
}

func (d *Disk) VerifiedContext(ctx context.Context, name string, size int64, digest string) (_ *os.File, err error) {
	defer d.heal(&err)
	if !validName(name) || size < 0 || size == int64(^uint64(0)>>1) {
		return nil, errors.New("invalid custody identity")
	}
	f, err := d.openObject(name)
	if err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			f.Close()
		}
	}()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() || st.Size() != size {
		return nil, ErrIntegrity
	}
	state, err := protectedfs.Protection(f)
	if err != nil || state != protectedfs.PrivateSealed {
		return nil, ErrIntegrity
	}
	complete, err := checkSealPersistence(f, d.identity, name, size, digest)
	if err != nil || !complete {
		return nil, errors.Join(ErrIntegrity, err)
	}
	h := secure.NewDigest()
	n, err := io.CopyBuffer(h, contextReader{ctx: ctx, reader: io.LimitReader(f, size+1)}, make([]byte, 32*1024))
	if err != nil {
		return nil, err
	}
	if n != size || hex.EncodeToString(h.Sum(nil)) != digest {
		return nil, ErrIntegrity
	}
	if _, err = f.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	ok = true
	return f, nil
}

// openObject binds regular-file metadata to the exact opened revision. A flat
// custody name may not be a symlink/reparse point or change during opening.
func (d *Disk) openObject(name string) (*os.File, error) {
	before, err := d.root().Lstat(name)
	if err != nil {
		return nil, err
	}
	if !before.Mode().IsRegular() {
		return nil, ErrIntegrity
	}
	f, err := d.root().Open(name)
	if err != nil {
		return nil, err
	}
	after, err := f.Stat()
	if err != nil || !os.SameFile(before, after) {
		f.Close()
		return nil, ErrIntegrity
	}
	return f, nil
}

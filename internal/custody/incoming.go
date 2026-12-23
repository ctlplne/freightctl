package custody

import (
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"io/fs"
	"os"
	"strings"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/protectedfs"
)

// Bytes from a network can take minutes to arrive, and one server-wide lock
// guards the storage quota. Holding that lock while a sender dawdles would
// make every tenant wait for one slow line, so an incoming object works
// like a reserved seat:
//
//  1. reserve, under the lock: check the quota and create the object's
//     private file at the full size it may take. Every later quota check
//     counts it, so the seat is taken from that moment;
//  2. receive, with no lock at all: the bytes arrive at the sender's pace;
//  3. publish, under the lock again: give the file its object's name, seal
//     it and let the caller record it in the same transaction.
//
// Until it is published the file is named recv_<object>, which nothing else
// treats as an object. A receiver that dies leaves one behind: its hold ends
// with the process, and a later quota check removes it.
const incomingPrefix = "recv_"

// An abandoned incoming file is removed once nobody holds it and nothing
// was written for staleIncoming; where the storage cannot say who holds a
// file, only after unheldIncoming.
const staleIncoming, unheldIncoming = 2 * time.Minute, time.Hour

type incoming struct {
	disk        *Disk
	name        string
	bound       int64
	data, hold  *os.File
	digest      hash.Hash
	count       int64
	written     fs.FileInfo // the file that got the bytes, once settled
	published   bool
	discardable bool
}

// object is the identity the file will have.
func (in *incoming) object() string { return in.name[len(in.name)-36:] }

// reserve makes room for one object of at most bound bytes, or says why not.
// The caller has its storage turn. It is fs.ErrExist if the object is already
// stored.
func (d *Disk) reserve(name string, bound, maximum int64) (_ *incoming, err error) {
	defer d.heal(&err)
	if !validName(name) || bound < 0 {
		return nil, errors.New("invalid custody identity or length")
	}
	if err = d.CheckIdentity(); err != nil {
		return nil, err
	}
	if _, err = d.root().Lstat(name); err == nil {
		return nil, fs.ErrExist
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	in := &incoming{disk: d, name: name, bound: bound, digest: secure.NewDigest(), discardable: true}
	// The hold is a second handle: closing the data handle must not end it,
	// and a network storage server that loses a lock while it is away must
	// not fail the bytes. Storage without file locks only loses the quick
	// clean-up of a dead receiver's file.
	in.data, err = d.create(incomingPrefix+name, bound, maximum, func(*os.File) error {
		var err error
		if in.hold, err = d.root().OpenFile(incomingPrefix+name, os.O_RDWR, 0); err == nil {
			_ = holdFile(in.hold)
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	return in, nil
}

// grow raises the room an object may take, if the store has it.
func (in *incoming) grow(bound, maximum int64) (err error) {
	defer in.disk.heal(&err)
	if bound <= in.bound {
		return nil
	}
	if err = in.disk.resize(in.data, bound, maximum); err != nil {
		return err
	}
	in.bound = bound
	return nil
}

// Write takes the next bytes of a sequential object.
func (in *incoming) Write(p []byte) (int, error) {
	if int64(len(p)) > in.bound-in.count {
		return 0, ErrCapacity
	}
	n, err := in.data.Write(p)
	in.digest.Write(p[:n])
	in.count += int64(n)
	return n, storageFull(err)
}

// fill takes all of src, which must fit in the reserved room.
func (in *incoming) fill(src io.Reader) (n int64, err error) {
	defer in.disk.heal(&err)
	return io.CopyBuffer(in, src, make([]byte, 32<<10))
}

// receive takes exactly size bytes from src and checks their SHA-256.
func (in *incoming) receive(src io.Reader, size int64, digest string) error {
	n, err := in.fill(io.LimitReader(src, size+1))
	if errors.Is(err, ErrCapacity) {
		return ErrIntegrity // one byte more than declared
	}
	if err != nil {
		return err
	}
	if n != size || in.sum() != digest {
		return ErrIntegrity
	}
	return in.settle(size)
}

func (in *incoming) sum() string { return hex.EncodeToString(in.digest.Sum(nil)) }

// settle ends the receiving: the object has size bytes, and anything large
// is on the disk before the publishing transaction, so that stays quick.
// Sealing flushes whatever is left.
func (in *incoming) settle(size int64) (err error) {
	defer in.disk.heal(&err)
	if size != in.bound {
		if err = in.disk.resize(in.data, size, unlimited); err != nil {
			return err
		}
		in.bound = size
	}
	if size > smallBody {
		if err = in.data.Sync(); err != nil {
			return err
		}
	}
	written, err := in.data.Stat()
	if err != nil {
		return err
	}
	if err = in.data.Close(); err != nil {
		return err
	}
	in.written = written
	return nil
}

// publish names and seals a settled object. After it
// the bytes are an ordinary sealed object that only the caller's commit
// makes a file; discard then removes it unless keep was called.
//
// The storage directory may have been replaced while the bytes arrived, as
// a restore does. They went to the old directory; a copy of it can hold the
// same reserved file, full size and half filled. So the file named here must
// be the very one that was written, or the sender is asked to try again.
func (in *incoming) publish(size int64, digest string) (err error) {
	defer in.disk.heal(&err)
	if in.written == nil || in.published {
		return errors.New("incoming object is not ready to publish")
	}
	root := in.disk.root()
	if err = in.disk.tallied(false, func(l *ledger) error {
		if _, err := root.Lstat(in.name); err == nil {
			return fs.ErrExist
		} else if !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		in.release()
		err := root.Rename(incomingPrefix+in.name, in.name)
		if errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("%w (%v)", ErrStorageStale, err)
		}
		if err == nil {
			l.noted(in.name, size, 1)
		}
		return err
	}); err != nil {
		return err
	}
	in.published = true
	f, err := protectedfs.OpenSealableAt(root, in.name)
	if err != nil {
		return err
	}
	st, err := f.Stat()
	if err == nil && !os.SameFile(in.written, st) {
		err = ErrStorageStale
	} else if err == nil && (!st.Mode().IsRegular() || st.Size() != size) {
		err = ErrIntegrity
	}
	if err != nil {
		return errors.Join(err, f.Close())
	}
	if err = in.disk.sealObject(f, in.name, size, digest); err != nil {
		_ = f.Close()
		return err
	}
	return nil
}

// keep leaves a published object in place: its commit may have happened, so
// only a retry or a storage check may judge it.
func (in *incoming) keep() { in.discardable = false }

// discard removes everything an unfinished object left, once.
func (in *incoming) discard() {
	if in == nil || !in.discardable {
		return
	}
	in.discardable = false
	_ = in.data.Close()
	name := incomingPrefix + in.name
	if in.published {
		name = in.name
	}
	_ = in.disk.unlinkAfter(in.release, name)
	_ = in.disk.sync()
}

// release ends the mark that says a receiver is alive. It happens together
// with what comes next, the object's name or the file's end, so a file
// without that mark has lost its receiver.
func (in *incoming) release() {
	if in.hold != nil {
		_ = in.hold.Close()
		in.hold = nil
	}
}

// receivingNow says an incoming file's receiver is alive, as far as the
// storage can tell.
func (d *Disk) receivingNow(info fs.FileInfo) bool {
	if !info.Mode().IsRegular() {
		return false
	}
	f, err := d.root().Open(info.Name())
	if err != nil {
		return false
	}
	defer f.Close()
	held, err := fileHeld(f)
	return held || err != nil && time.Since(info.ModTime()) < unheldIncoming
}

// lost says an incoming file has no receiver any more. Receivers make their
// file, name it and remove it in one change with the mark that they are
// alive, so whoever looks between two changes is never wrong about that.
func (d *Disk) lost(info fs.FileInfo) (lost bool, err error) {
	err = d.tallied(false, func(*ledger) error {
		now, err := d.root().Lstat(info.Name())
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		lost = err == nil && os.SameFile(info, now) && !d.receivingNow(now)
		return err
	})
	return lost, err
}

// abandoned says an incoming file's receiver is gone. The caller holds
// the tally, or has its storage turn where there is none, so no receiver is
// between creating a file and holding it.
func (d *Disk) abandoned(info fs.FileInfo, now time.Time) bool {
	age := now.Sub(info.ModTime())
	if !strings.HasPrefix(info.Name(), incomingPrefix) || !info.Mode().IsRegular() || age < staleIncoming {
		return false
	}
	f, err := d.root().Open(info.Name())
	if err != nil {
		return false
	}
	defer f.Close()
	held, err := fileHeld(f)
	if err != nil {
		return age >= unheldIncoming
	}
	return !held
}

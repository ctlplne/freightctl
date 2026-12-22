package custody

import (
	"errors"
	"io"
	"os"

	"golang.org/x/sys/unix"
)

// On a mounted Windows share Linux turns a lock on the whole file into one
// the server enforces, and it would refuse even the receiver's own writes
// through its other handle. So the mark is one byte far past any object's
// end. It belongs to the open handle, not to the process.
func holdRange() *unix.Flock_t {
	return &unix.Flock_t{Type: unix.F_WRLCK, Whence: io.SeekStart, Start: 1 << 62, Len: 1}
}

// holdFile marks f as in use through this handle. The operating system
// keeps the mark until the handle closes or the process ends, so a crashed
// receiver never looks alive.
func holdFile(f *os.File) error { return unix.FcntlFlock(f.Fd(), unix.F_OFD_SETLK, holdRange()) }

// fileHeld says whether some process still holds the file f is open on,
// through any other handle, even in this process.
func fileHeld(f *os.File) (bool, error) {
	mark := holdRange()
	if err := unix.FcntlFlock(f.Fd(), unix.F_OFD_GETLK, mark); err != nil {
		return false, err
	}
	return mark.Type != unix.F_UNLCK, nil
}

// heldElsewhere says holdFile failed because somebody else holds the file.
func heldElsewhere(err error) bool { return errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EACCES) }

// noFileLocks says holdFile failed because the storage cannot lock files.
func noFileLocks(err error) bool {
	return errors.Is(err, unix.ENOLCK) || errors.Is(err, unix.ENOTSUP) || errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.ENOSYS) || errors.Is(err, unix.EINVAL)
}

// releaseHold ends this handle's hold without closing it.
func releaseHold(f *os.File) error {
	mark := holdRange()
	mark.Type = unix.F_UNLCK
	return unix.FcntlFlock(f.Fd(), unix.F_OFD_SETLK, mark)
}

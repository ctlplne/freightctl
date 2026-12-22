//go:build unix && !linux

package custody

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

// holdFile marks f as in use through this handle. The operating system
// keeps the mark until the handle closes or the process ends, so a crashed
// receiver never looks alive.
func holdFile(f *os.File) error { return unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB) }

// fileHeld says whether some process still holds the file f is open on,
// through any other handle, even in this process.
func fileHeld(f *os.File) (bool, error) {
	err := unix.Flock(int(f.Fd()), unix.LOCK_SH|unix.LOCK_NB)
	if errors.Is(err, unix.EWOULDBLOCK) || errors.Is(err, unix.EAGAIN) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	return false, unix.Flock(int(f.Fd()), unix.LOCK_UN)
}

// heldElsewhere says holdFile failed because somebody else holds the file.
func heldElsewhere(err error) bool {
	return errors.Is(err, unix.EWOULDBLOCK) || errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EINTR)
}

// noFileLocks says holdFile failed because the storage cannot lock files.
func noFileLocks(err error) bool {
	return errors.Is(err, unix.ENOLCK) || errors.Is(err, unix.ENOTSUP) || errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.ENOSYS) || errors.Is(err, unix.EINVAL)
}

// releaseHold ends this handle's hold without closing it.
func releaseHold(f *os.File) error { return unix.Flock(int(f.Fd()), unix.LOCK_UN) }

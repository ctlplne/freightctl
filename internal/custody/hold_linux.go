package custody

import (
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

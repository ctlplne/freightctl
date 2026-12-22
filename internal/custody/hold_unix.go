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

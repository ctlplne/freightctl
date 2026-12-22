//go:build windows

package custody

import (
	"errors"
	"os"

	"golang.org/x/sys/windows"
)

// Windows byte-range locks also refuse other handles' reads and writes of
// the locked bytes, so the mark sits far past any object's end.
func holdRange() *windows.Overlapped { return &windows.Overlapped{OffsetHigh: 1 << 30} }

// holdFile marks f as in use through this handle. Windows keeps the mark
// until the handle closes or the process ends, so a crashed receiver never
// looks alive.
func holdFile(f *os.File) error {
	return windows.LockFileEx(windows.Handle(f.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, holdRange())
}

// fileHeld says whether some process still holds the file f is open on,
// through any other handle, even in this process.
func fileHeld(f *os.File) (bool, error) {
	h := windows.Handle(f.Fd())
	err := windows.LockFileEx(h, windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, holdRange())
	if errors.Is(err, windows.ERROR_LOCK_VIOLATION) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	return false, windows.UnlockFileEx(h, 0, 1, 0, holdRange())
}

// heldElsewhere says holdFile failed because somebody else holds the file.
func heldElsewhere(err error) bool {
	return errors.Is(err, windows.ERROR_LOCK_VIOLATION) || errors.Is(err, windows.ERROR_IO_PENDING)
}

// noFileLocks says holdFile failed because the storage cannot lock files.
func noFileLocks(err error) bool {
	return errors.Is(err, windows.ERROR_NOT_SUPPORTED) || errors.Is(err, windows.ERROR_INVALID_FUNCTION)
}

// releaseHold ends this handle's hold without closing it.
func releaseHold(f *os.File) error {
	return windows.UnlockFileEx(windows.Handle(f.Fd()), 0, 1, 0, holdRange())
}

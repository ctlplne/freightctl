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

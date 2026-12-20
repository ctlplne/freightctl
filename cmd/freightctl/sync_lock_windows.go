//go:build windows

package main

import (
	"errors"
	"os"

	"golang.org/x/sys/windows"
)

// lockFile takes an exclusive lock on f without waiting. Windows holds it
// until f is closed or the process ends, so a crashed sync never leaves a
// stale lock behind. busy reports that another process holds it.
func lockFile(f *os.File) (busy bool, err error) {
	var overlapped windows.Overlapped
	err = windows.LockFileEx(windows.Handle(f.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &overlapped)
	return errors.Is(err, windows.ERROR_LOCK_VIOLATION), err
}

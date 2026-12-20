//go:build !unix && !windows

package main

import (
	"errors"
	"os"
)

// lockFile: without an operating-system lock, sync refuses to run rather
// than risk two runs replacing each other's state.
func lockFile(*os.File) (busy bool, err error) {
	return false, errors.New("this platform has no file lock for the sync state")
}

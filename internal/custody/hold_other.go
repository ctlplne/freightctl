//go:build !unix && !windows

package custody

import (
	"errors"
	"os"
)

var errNoHold = errors.New("this platform cannot mark a file as in use")

func holdFile(*os.File) error         { return errNoHold }
func fileHeld(*os.File) (bool, error) { return false, errNoHold }
func heldElsewhere(error) bool        { return false }
func noFileLocks(err error) bool      { return errors.Is(err, errNoHold) }
func releaseHold(*os.File) error      { return nil }

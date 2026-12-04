//go:build !windows

package custody

import (
	"errors"
	"syscall"
)

// staleHandle reports an NFS (or other network filesystem) handle that the
// server no longer recognises.
func staleHandle(err error) bool { return errors.Is(err, syscall.ESTALE) }

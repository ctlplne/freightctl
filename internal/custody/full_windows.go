package custody

import (
	"errors"
	"syscall"
)

// noSpace reports a full volume: ERROR_HANDLE_DISK_FULL (39) or
// ERROR_DISK_FULL (112), which Windows returns where Unix says ENOSPC.
func noSpace(err error) bool {
	return errors.Is(err, syscall.Errno(39)) || errors.Is(err, syscall.Errno(112))
}

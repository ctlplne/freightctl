//go:build !windows

package custody

import (
	"errors"
	"syscall"
)

// noSpace reports a full filesystem (ENOSPC) or an exhausted disk quota
// (EDQUOT).
func noSpace(err error) bool {
	return errors.Is(err, syscall.ENOSPC) || errors.Is(err, syscall.EDQUOT)
}

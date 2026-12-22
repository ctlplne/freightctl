//go:build unix

package custody

import "golang.org/x/sys/unix"

// errNoLocksHere is what a mount without file locks answers.
var errNoLocksHere error = unix.ENOLCK

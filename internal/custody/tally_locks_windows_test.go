//go:build windows

package custody

import "golang.org/x/sys/windows"

// errNoLocksHere is what a share without file locks answers.
var errNoLocksHere error = windows.ERROR_NOT_SUPPORTED

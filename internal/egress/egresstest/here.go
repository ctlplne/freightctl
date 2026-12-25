// Package egresstest lets a test open connections the way an installation
// does whose operator set no network rules: to this machine and the Internet.
package egresstest

import (
	"context"

	"github.com/ctlplne/freightctl/internal/egress"
)

// Here returns ctx with the standard rules, for a tenant that has none of its
// own.
func Here(ctx context.Context) context.Context {
	return egress.For(ctx, egress.Standard(), "00000000-0000-4000-8000-000000000001")
}

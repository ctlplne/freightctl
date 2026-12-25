package notify

import (
	"errors"

	"github.com/ctlplne/freightctl/internal/egress"
)

// unreached names why a message did not arrive. Two reasons are ours: the
// operator's network rules do not allow the address, or its name has none.
// Otherwise the other side did not answer.
func unreached(err error, nameless, unanswered string) string {
	switch {
	case errors.Is(err, egress.ErrNotAllowed):
		return "network_not_allowed"
	case errors.Is(err, egress.ErrName):
		return nameless
	}
	return unanswered
}

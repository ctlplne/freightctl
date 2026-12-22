package api

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/ctlplne/freightctl/internal/admission"
	"github.com/ctlplne/freightctl/internal/store"
)

// How this server shares its places and turns out; internal/admission says
// what they are.
const (
	// turnSlots is how many requests are worked on at once: as many as the
	// PostgreSQL pool has connections, so a turn seldom waits for one.
	turnSlots = 8
	// guestTurns bounds the work for people without an account, so that
	// they never take every turn from those with one.
	guestTurns = 6
	// formTurns bounds the storing of files that came through form links.
	formTurns = 4
	// errandTurns bounds requests that make the server wait for somebody
	// else's while it holds a database connection: a delivery, a collection,
	// a probe, a scan, a model. longTurns bounds those that read whole
	// files. However slow either are, turns stay free for everything else.
	errandTurns, longTurns = 3, 3
	// turnWait is how long a request waits for its turn before it is told to
	// come back.
	turnWait = 5 * time.Second
	// DefaultMaxRequests is how many requests are inside at once unless the
	// operator says otherwise; most of them wait for their client's line.
	DefaultMaxRequests = 256
	MinMaxRequests     = 16
	MaxMaxRequests     = 8192
)

// requestShares lets one address hold a quarter of the places and one tenant
// half of them, so neither a single machine nor one busy tenant can fill the
// room for everybody else.
func requestShares(places int, r *http.Request) []admission.Share {
	shares := []admission.Share{{Key: "address " + admission.Machine(r.RemoteAddr), Most: places / 4, Reason: "address_share_busy"}}
	if tenant := pathTenant(r.URL.Path); tenant != "" {
		shares = append(shares, admission.Share{Key: "tenant " + tenant, Most: places / 2, Reason: "tenant_share_busy"})
	}
	return shares
}

// pathTenant is the tenant a request names. It is only named, not proven:
// good enough to share places out, never to decide what anyone may do.
func pathTenant(path string) string {
	p := strings.SplitN(path, "/", 5)
	if len(p) < 4 || p[1] != "v1" || p[2] != "tenants" && p[2] != "shared" || !store.ValidID(p[3]) {
		return ""
	}
	return p[3]
}

func turnOf(r *http.Request) *admission.Turn { return admission.From(r.Context()) }

// errBusy is answered 503 capacity_busy: no turn came in time.
var errBusy = errors.New("no turn came in time")

// errand makes a request one of the few for which the server waits for
// somebody else's; long, one of the few that read whole files.
func (s *Server) errand(ctx context.Context) error { return smallPool(ctx, s.errandTurns) }
func (s *Server) long(ctx context.Context) error   { return smallPool(ctx, s.longTurns) }

func smallPool(ctx context.Context, pool admission.Pool) error {
	if admission.From(ctx).Join(ctx, pool, turnWait) {
		return nil
	}
	return errBusy
}

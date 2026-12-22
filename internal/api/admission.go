package api

import (
	"context"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/ctlplne/freightctl/internal/store"
)

// Admission keeps slow lines and working time apart. Think of a post office:
// everybody inside has a place to stand, and there are many; only a few are
// being served at a counter. Whoever still has to fill in a form, or is
// reading the answer, steps aside, and the counter is free for the next.
//
// Likewise a request holds a place from start to end but has a turn only
// while the server works for it. It has none while its body is still
// arriving, nor once its answer goes out, because those take as long as the
// client's line does. So slow lines, and clients who stop half way on
// purpose, cost places and never turns.
const (
	// turnSlots is how many requests are worked on at once: as many as the
	// PostgreSQL pool has connections, so a turn seldom waits for one.
	turnSlots = 8
	// guestTurns bounds the work for people without an account, so that
	// they never take every turn from those with one.
	guestTurns = 6
	// formTurns bounds the storing of files that came through form links.
	formTurns = 4
	// turnWait is how long a new request waits for its turn before it is
	// told to come back. One whose body has arrived, or whose answer is
	// going out, has been let in already: after returnWait it goes on
	// without a turn, and PostgreSQL's pool is the limit behind it.
	turnWait, returnWait = 5 * time.Second, 30 * time.Second
	// DefaultMaxRequests is how many requests are inside at once unless the
	// operator says otherwise; most of them wait for their client's line.
	DefaultMaxRequests = 256
	MinMaxRequests     = 16
	MaxMaxRequests     = 8192
)

// door counts who is inside. One address may hold a quarter of the places
// and one tenant half of them, so neither a single machine nor one busy
// tenant can fill the room for everybody else.
type door struct {
	mu     sync.Mutex
	limit  int
	inside int
	shares map[string]int
}

func newDoor(limit int) *door { return &door{limit: limit, shares: map[string]int{}} }

// enter takes a place for one request, or names what is full.
func (d *door) enter(address, tenant string) (leave func(), full string) {
	shares := []struct {
		key    string
		most   int
		reason string
	}{{"address " + address, d.limit / 4, "address_share_busy"}, {"tenant " + tenant, d.limit / 2, "tenant_share_busy"}}
	if tenant == "" {
		shares = shares[:1]
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.inside >= d.limit {
		return nil, "capacity_busy"
	}
	for _, s := range shares {
		if d.shares[s.key] >= s.most {
			return nil, s.reason
		}
	}
	d.inside++
	for _, s := range shares {
		d.shares[s.key]++
	}
	return func() {
		d.mu.Lock()
		defer d.mu.Unlock()
		d.inside--
		for _, s := range shares {
			if d.shares[s.key]--; d.shares[s.key] <= 0 {
				delete(d.shares, s.key)
			}
		}
	}, ""
}

func (d *door) count() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.inside
}

// clientAddress is what a request's share is counted by: its address, or
// the /64 network of an IPv6 one, since one machine can use all of that.
func clientAddress(remote string) string {
	at, err := netip.ParseAddrPort(remote)
	if err != nil {
		return remote
	}
	address := at.Addr().Unmap().WithZone("")
	if address.Is6() {
		if network, err := address.Prefix(64); err == nil {
			return network.String()
		}
	}
	return address.String()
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

// turn is one request's right to have the server work for it. A request can
// join a smaller pool too, such as the one for guests; it then has a turn
// only while it holds a slot in each. Smaller pools are always taken first,
// and nobody holding the large one waits for a small one, so requests can
// never wait for each other in a circle. A nil turn is always one's own.
type turn struct {
	mu       sync.Mutex
	pools    []chan struct{} // smaller ones first, the server's own last
	held     bool
	answered bool
}

type turnKey struct{}

func turnOf(r *http.Request) *turn {
	t, _ := r.Context().Value(turnKey{}).(*turn)
	return t
}

// take waits for a slot in every pool, at most limit and no longer than ctx
// lives. It changes nothing when it answers false.
func (t *turn) take(ctx context.Context, limit time.Duration) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.takeLocked(ctx, limit)
}

func (t *turn) takeLocked(ctx context.Context, limit time.Duration) bool {
	if t.held {
		return true
	}
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	for i, pool := range t.pools {
		select {
		case pool <- struct{}{}:
			continue
		default:
		}
		select {
		case pool <- struct{}{}:
		case <-ctx.Done():
			for _, taken := range t.pools[:i] {
				<-taken
			}
			return false
		}
	}
	t.held = true
	return true
}

// giveBack lets somebody else have the turn.
func (t *turn) giveBack() {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.giveBackLocked()
}

func (t *turn) giveBackLocked() {
	if !t.held {
		return
	}
	t.held = false
	for _, pool := range t.pools {
		<-pool
	}
}

// join adds a smaller pool to the turn for the rest of the request. While it
// waits, at most limit, it has no turn at all.
func (t *turn) join(ctx context.Context, pool chan struct{}, limit time.Duration) bool {
	if t == nil {
		return true
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	pools := append([]chan struct{}{pool}, t.pools...)
	if t.held {
		select {
		case pool <- struct{}{}:
			t.pools = pools
			return true
		default:
		}
	}
	if limit <= 0 {
		return false
	}
	t.giveBackLocked()
	t.pools = pools
	return t.takeLocked(ctx, limit)
}

// arrived takes the turn back once a request's body is here.
func (t *turn) arrived(ctx context.Context) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.answered {
		t.takeLocked(ctx, returnWait)
	}
}

// answer ends the turn: from here on the client's line sets the pace.
func (t *turn) answer() {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.answered = true
	t.giveBackLocked()
}

// borrow takes a turn for one step of an answer that is already going out,
// such as reading the next part of a file. The caller ends it with done.
func (t *turn) borrow(ctx context.Context) (done func()) {
	if t == nil {
		return func() {}
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.held || !t.takeLocked(ctx, returnWait) {
		return func() {}
	}
	return t.giveBack
}

// arrivingBody gives the turn back while the client is still sending and
// takes it again when the last byte is here.
type arrivingBody struct {
	io.ReadCloser
	ctx  context.Context
	turn *turn
	left int64 // bytes still to come; negative when the client named no length
	here bool
}

func (b *arrivingBody) Read(p []byte) (int, error) {
	if b.here || len(p) == 0 {
		return b.ReadCloser.Read(p)
	}
	b.turn.giveBack()
	n, err := b.ReadCloser.Read(p)
	if b.left > 0 {
		b.left -= int64(n)
	}
	if b.left == 0 || err != nil {
		b.here = true
		b.turn.arrived(b.ctx)
	}
	return n, err
}

// turnReader reads a file that is being sent to a client. Each read checks
// the account again and uses PostgreSQL and the disk, so each has a turn;
// the sending in between has none.
type turnReader struct {
	io.ReaderAt
	ctx  context.Context
	turn *turn
}

func (r turnReader) ReadAt(p []byte, offset int64) (int, error) {
	defer r.turn.borrow(r.ctx)()
	return r.ReaderAt.ReadAt(p, offset)
}

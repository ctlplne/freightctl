// Package admission keeps slow lines and working time apart, for every
// server freightctl runs.
//
// Think of a post office: everybody inside has a place to stand, and there
// are many; only a few are being served at a counter. Whoever still has to
// fill in a form, or is reading the answer, steps aside, and the counter is
// free for the next.
//
// Likewise a request or a session holds a place from start to end but has a
// turn only while the server works for it. It has none while its bytes are
// still arriving, nor once its answer goes out, because those take as long
// as the client's line does. So slow lines, and clients who stop half way on
// purpose, cost places and never turns.
package admission

import (
	"context"
	"io"
	"net/netip"
	"sync"
	"time"
)

// Door counts who is inside and shares the places out, so that nobody can
// fill the room for everybody else.
type Door struct {
	mu     sync.Mutex
	places int
	inside int
	shares map[string]int
}

// Share bounds how many of the places whoever Key names may hold. Reason
// says so when they hold them all.
type Share struct {
	Key    string
	Most   int
	Reason string
}

func NewDoor(places int) *Door { return &Door{places: places, shares: map[string]int{}} }

// Enter takes a place, or names what is full: a share's reason, or "full"
// when no place is left at all. The caller must call leave exactly once.
func (d *Door) Enter(shares ...Share) (leave func(), full string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.inside >= d.places {
		return nil, Full
	}
	for _, s := range shares {
		if d.shares[s.Key] >= s.Most {
			return nil, s.Reason
		}
	}
	d.inside++
	for _, s := range shares {
		d.shares[s.Key]++
	}
	return func() {
		d.mu.Lock()
		defer d.mu.Unlock()
		d.inside--
		for _, s := range shares {
			if d.shares[s.Key]--; d.shares[s.Key] <= 0 {
				delete(d.shares, s.Key)
			}
		}
	}, ""
}

// Full is what Enter answers when every place is taken.
const Full = "full"

// Part is one n-th of the places as a share, and at least four, so that a
// small room is never split into nothing.
func (d *Door) Part(n int) int { return max(d.places/n, 4) }

// Peer lets one machine hold a quarter of the places.
func (d *Door) Peer(remote string) Share {
	return Share{Key: "address " + Machine(remote), Most: d.Part(4), Reason: "address_share_busy"}
}

// Account lets one account hold a quarter of the places and one tenant half.
func (d *Door) Account(tenant, actor string) []Share {
	return []Share{{Key: "account " + tenant + " " + actor, Most: d.Part(4), Reason: "account_share_busy"}, d.Tenant(tenant)}
}

// Tenant lets one tenant hold half of the places.
func (d *Door) Tenant(tenant string) Share {
	return Share{Key: "tenant " + tenant, Most: d.Part(2), Reason: "tenant_share_busy"}
}

// Places is how many may be inside, Inside how many are.
func (d *Door) Places() int { return d.places }
func (d *Door) Inside() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.inside
}

// Machine is what shares are counted by for a peer at remote ("host:port"):
// its address, or the /64 network of an IPv6 one, since one machine can use
// all of that.
func Machine(remote string) string {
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

// Pool is a number of turns.
type Pool chan struct{}

func NewPool(turns int) Pool { return make(Pool, turns) }

// ReturnWait is how long somebody who was let in already waits for the next
// turn: after it they go on without one, because their bytes are here and
// sending them away would only make them come again.
const ReturnWait = 30 * time.Second

// Turn is one request's right to have the server work for it. A request can
// join a smaller pool too, such as the one for guests; it then has a turn
// only while it holds a slot in each. Smaller pools are always taken first,
// and nobody holding the large one waits for a small one, so requests can
// never wait for each other in a circle. A nil Turn is always one's own.
type Turn struct {
	mu       sync.Mutex
	pools    []Pool // smaller ones first, the server's own last
	held     bool
	answered bool
}

func NewTurn(pool Pool) *Turn { return &Turn{pools: []Pool{pool}} }

type turnKey struct{}

// With gives everything done for ctx this turn; From finds it again, or nil.
func With(ctx context.Context, t *Turn) context.Context {
	return context.WithValue(ctx, turnKey{}, t)
}
func From(ctx context.Context) *Turn {
	t, _ := ctx.Value(turnKey{}).(*Turn)
	return t
}

// Elsewhere runs fn, which waits for another server: a directory, a mail
// relay, an identity provider. Meanwhile somebody else has the turn, however
// slow that server is. fn must hold no lock and no database connection.
func Elsewhere(ctx context.Context, fn func()) {
	t := From(ctx)
	if t.aside() {
		defer t.arrived(ctx)
	}
	fn()
}

// aside gives a held turn back and says whether there was one.
func (t *Turn) aside() bool {
	if t == nil {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	held := t.held
	t.giveBack()
	return held
}

// Take waits for a slot in every pool, at most limit and no longer than ctx
// lives. It changes nothing when it answers false.
func (t *Turn) Take(ctx context.Context, limit time.Duration) bool {
	if t == nil {
		return true
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.take(ctx, limit)
}

func (t *Turn) take(ctx context.Context, limit time.Duration) bool {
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

// GiveBack lets somebody else have the turn.
func (t *Turn) GiveBack() {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.giveBack()
}

func (t *Turn) giveBack() {
	if !t.held {
		return
	}
	t.held = false
	for _, pool := range t.pools {
		<-pool
	}
}

// Join adds a smaller pool to the turn for the rest of the request. While it
// waits, at most limit, it has no turn at all; with no limit to wait it
// answers at once and keeps the turn.
func (t *Turn) Join(ctx context.Context, pool Pool, limit time.Duration) bool {
	if t == nil {
		return true
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	pools := append([]Pool{pool}, t.pools...)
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
	t.giveBack()
	t.pools = pools
	return t.take(ctx, limit)
}

// Answer ends the turn: from here on the client's line sets the pace.
func (t *Turn) Answer() {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.answered = true
	t.giveBack()
}

// Borrow takes a turn for one step of an answer that is already going out,
// such as reading the next part of a file. The caller ends it with done.
func (t *Turn) Borrow(ctx context.Context) (done func()) {
	if t == nil {
		return func() {}
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.held || !t.take(ctx, ReturnWait) {
		return func() {}
	}
	return t.GiveBack
}

// Arriving wraps a body of length bytes, or of unknown length when that is
// negative: the turn is given back while the client is still sending, and
// taken again when the last byte is here.
func (t *Turn) Arriving(ctx context.Context, body io.ReadCloser, length int64) io.ReadCloser {
	return &arriving{ReadCloser: body, ctx: ctx, turn: t, left: length}
}

type arriving struct {
	io.ReadCloser
	ctx  context.Context
	turn *Turn
	left int64
	here bool
}

func (b *arriving) Read(p []byte) (int, error) {
	if b.here || len(p) == 0 {
		return b.ReadCloser.Read(p)
	}
	b.turn.GiveBack()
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

func (t *Turn) arrived(ctx context.Context) {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.answered {
		t.take(ctx, ReturnWait)
	}
}

// Sending wraps a file that is being sent to a client. Each read checks the
// account again and uses PostgreSQL and the disk, so each has a turn; the
// sending in between has none.
func (t *Turn) Sending(ctx context.Context, file io.ReaderAt) io.ReaderAt {
	return sending{file, ctx, t}
}

type sending struct {
	io.ReaderAt
	ctx  context.Context
	turn *Turn
}

func (r sending) ReadAt(p []byte, offset int64) (int, error) {
	defer r.turn.Borrow(r.ctx)()
	return r.ReaderAt.ReadAt(p, offset)
}

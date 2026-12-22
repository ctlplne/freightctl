package admission

import (
	"bytes"
	"context"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const shareTenant, otherTenant = "one tenant", "another tenant"

// shares gives one address a quarter of 16 places and one tenant half.
func shares(address, tenant string) []Share {
	s := []Share{{"address " + address, 4, "address_share_busy"}}
	if tenant != "" {
		s = append(s, Share{"tenant " + tenant, 8, "tenant_share_busy"})
	}
	return s
}

// One address may take a quarter of the places and one tenant half, so there
// is always room for somebody else; whoever leaves makes room again.
func TestTheDoorKeepsRoomForEverybody(t *testing.T) {
	d := NewDoor(16)
	enter := func(address, tenant, want string) func() {
		t.Helper()
		leave, full := d.Enter(shares(address, tenant)...)
		if full != want || (leave == nil) != (want != "") {
			t.Fatalf("%s for %q: %q, want %q", address, tenant, full, want)
		}
		return leave
	}
	var leave []func()
	for range 4 {
		leave = append(leave, enter("192.0.2.1", shareTenant, ""))
	}
	enter("192.0.2.1", otherTenant, "address_share_busy")
	for range 4 {
		leave = append(leave, enter("192.0.2.2", shareTenant, ""))
	}
	enter("192.0.2.3", shareTenant, "tenant_share_busy")
	for _, address := range []string{"192.0.2.4", "192.0.2.5"} {
		for range 4 {
			leave = append(leave, enter(address, "", ""))
		}
	}
	enter("192.0.2.6", otherTenant, Full)
	leave[0]()
	enter("192.0.2.6", otherTenant, "")()
	for _, l := range leave[1:] {
		l()
	}
	if d.Inside() != 0 || len(d.shares) != 0 {
		t.Fatal("an empty room still counts somebody", d.Inside(), d.shares)
	}
}

func TestSharesAreCountedByMachine(t *testing.T) {
	for remote, want := range map[string]string{
		"192.0.2.7:4711":                    "192.0.2.7",
		"[::ffff:192.0.2.7]:4711":           "192.0.2.7",
		"[2001:db8:1:2:aaaa::1]:4711":       "2001:db8:1:2::/64",
		"[2001:db8:1:2:bbbb:cccc::2]:4712":  "2001:db8:1:2::/64",
		"[fe80::1%en0]:4711":                "fe80::/64",
		"no address, as from a test double": "no address, as from a test double",
	} {
		if got := Machine(remote); got != want {
			t.Errorf("%s: %s, want %s", remote, got, want)
		}
	}
}

// gate is a body that is still on its way until it is opened.
type gate struct {
	first, rest io.Reader
	asked, open chan struct{}
	once        sync.Once
}

func newGate(first, rest string) *gate {
	return &gate{first: strings.NewReader(first), rest: strings.NewReader(rest), asked: make(chan struct{}), open: make(chan struct{})}
}
func (g *gate) Read(p []byte) (int, error) {
	if n, err := g.first.Read(p); err == nil {
		return n, nil
	}
	g.once.Do(func() { close(g.asked) })
	<-g.open
	return g.rest.Read(p)
}
func (g *gate) Close() error { return nil }

// A request has a turn while the server works: before its body is asked for
// and after its last byte, but not in between, and not once it answers.
func TestATurnIsForWorkNotForWaiting(t *testing.T) {
	for _, length := range []int64{10, -1} { // a named length, and a chunked body without one
		turns := NewPool(1)
		work := NewTurn(turns)
		if !work.Take(t.Context(), time.Second) || len(turns) != 1 {
			t.Fatal("no first turn")
		}
		g := newGate("12345", "67890")
		body := work.Arriving(t.Context(), g, length)
		got := make(chan []byte, 1)
		go func() {
			data, _ := io.ReadAll(body)
			got <- data
		}()
		<-g.asked
		// Somebody else can be served now, and the body, once here, waits.
		other := NewTurn(turns)
		if !other.Take(t.Context(), time.Second) {
			t.Fatal("a body on its way kept the turn")
		}
		close(g.open)
		select {
		case <-got:
			t.Fatal("the request went on without a turn")
		case <-time.After(50 * time.Millisecond):
		}
		other.GiveBack()
		if data := <-got; string(data) != "1234567890" {
			t.Fatalf("body %q", data)
		}
		if len(turns) != 1 {
			t.Fatal("no turn for the work after the body")
		}
		work.Answer()
		if len(turns) != 0 {
			t.Fatal("the turn outlived the start of the answer")
		}
		work.arrived(t.Context())
		if len(turns) != 0 {
			t.Fatal("an answered request took another turn")
		}
		// Reading the next part of a file for that answer is work again.
		during := 0
		part := work.Sending(t.Context(), readerAtFunc(func(p []byte, _ int64) (int, error) { during = len(turns); return len(p), nil }))
		if _, err := part.ReadAt(make([]byte, 4), 0); err != nil || during != 1 || len(turns) != 0 {
			t.Fatal("reading the next part", err, during, len(turns))
		}
	}
}

type readerAtFunc func([]byte, int64) (int, error)

func (f readerAtFunc) ReadAt(p []byte, off int64) (int, error) { return f(p, off) }

// Requests that queue for a small pool hold nothing meanwhile, so they never
// keep a turn from anybody, and nobody waits in a circle.
func TestWaitingForASmallPoolHoldsNothing(t *testing.T) {
	turns, small := NewPool(2), NewPool(1)
	in := func() *Turn {
		w := NewTurn(turns)
		if !w.Take(t.Context(), time.Second) {
			t.Fatal("no turn")
		}
		return w
	}
	first, second := in(), in()
	if !first.Join(t.Context(), small, 0) {
		t.Fatal("a free pool refused")
	}
	if second.Join(t.Context(), small, 0) {
		t.Fatal("two in a pool for one")
	}
	if len(turns) != 2 {
		t.Fatal("a refusal cost the turn")
	}
	joined := make(chan bool, 1)
	go func() { joined <- second.Join(t.Context(), small, 5*time.Second) }()
	for deadline := time.Now().Add(2 * time.Second); len(turns) != 1; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("a request kept its turn while it waited for the small pool")
		}
	}
	first.Answer()
	if !<-joined || len(turns) != 1 || len(small) != 1 {
		t.Fatal("the next in line", len(turns), len(small))
	}
	second.Answer()
	if len(turns) != 0 || len(small) != 0 {
		t.Fatal("slots left behind", len(turns), len(small))
	}

	// Waiting ends with the request, and leaves nothing taken.
	holder := in()
	holder.Join(t.Context(), small, 0)
	gone, leave := context.WithCancel(t.Context())
	w := in()
	leave()
	if w.Join(gone, small, time.Minute) || len(turns) != 1 {
		t.Fatal("a request that ended still waits", len(turns))
	}
	holder.Answer()
}

// A crowd of mixed requests on real pools: never more at work than there are
// turns, never more guests than guests' turns, and everybody gets served.
func TestACrowdIsServedInTurn(t *testing.T) {
	turns, guests := NewPool(8), NewPool(6)
	var working, guesting, mostWorking, mostGuesting atomic.Int32
	raise := func(n, most *atomic.Int32) {
		now := n.Add(1)
		for m := most.Load(); now > m && !most.CompareAndSwap(m, now); m = most.Load() {
		}
	}
	var wg sync.WaitGroup
	for i := range 200 {
		wg.Go(func() {
			w := NewTurn(turns)
			if !w.Take(t.Context(), time.Minute) {
				t.Error("never served")
				return
			}
			guest := i%2 == 0
			if guest && !w.Join(t.Context(), guests, time.Minute) {
				t.Error("a guest was never served")
				return
			}
			body := w.Arriving(t.Context(), io.NopCloser(iotestSlow{bytes.NewReader(make([]byte, 64))}), 64)
			if _, err := io.ReadFull(body, make([]byte, 64)); err != nil {
				t.Error(err)
			}
			raise(&working, &mostWorking)
			if guest {
				raise(&guesting, &mostGuesting)
			}
			time.Sleep(time.Millisecond)
			if guest {
				guesting.Add(-1)
			}
			working.Add(-1)
			w.Answer()
		})
	}
	wg.Wait()
	if len(turns) != 0 || len(guests) != 0 || mostWorking.Load() > 8 || mostGuesting.Load() > 6 {
		t.Fatal("turns", len(turns), "guests", len(guests), "most at work", mostWorking.Load(), "most guests", mostGuesting.Load())
	}
}

// iotestSlow hands out one byte at a time, as a slow line does.
type iotestSlow struct{ r io.Reader }

func (s iotestSlow) Read(p []byte) (int, error) {
	time.Sleep(20 * time.Microsecond)
	return s.r.Read(p[:1])
}

// Without a turn to keep, everything is still allowed: a probe, or a test
// that calls a handler directly.
func TestNoTurnMeansNoLimit(t *testing.T) {
	var none *Turn
	if !none.Take(t.Context(), 0) || !none.Join(t.Context(), NewPool(0), 0) {
		t.Fatal("a request without a turn was refused")
	}
	none.GiveBack()
	none.Answer()
	none.Borrow(t.Context())()
	body := none.Arriving(t.Context(), io.NopCloser(strings.NewReader("whole")), 5)
	if data, err := io.ReadAll(body); err != nil || string(data) != "whole" {
		t.Fatal(string(data), err)
	}
}

// While another server is asked, somebody else has the turn; it is taken
// again for the work that follows, unless the answer is already going out.
func TestWaitingElsewhereLeavesTheTurn(t *testing.T) {
	turns := NewPool(1)
	work := NewTurn(turns)
	ctx := With(t.Context(), work)
	if From(ctx) != work || From(t.Context()) != nil || !work.Take(ctx, time.Second) {
		t.Fatal("no turn")
	}
	during := -1
	Elsewhere(ctx, func() { during = len(turns) })
	if during != 0 || len(turns) != 1 {
		t.Fatal("turns while waiting and after it:", during, len(turns))
	}
	work.Answer()
	Elsewhere(ctx, func() { during = len(turns) })
	if during != 0 || len(turns) != 0 {
		t.Fatal("an answered request took a turn again:", during, len(turns))
	}
	ran := false
	Elsewhere(t.Context(), func() { ran = true })
	if !ran {
		t.Fatal("without a turn nothing ran")
	}
}

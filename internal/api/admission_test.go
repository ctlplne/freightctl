package api

import (
	"bytes"
	"context"

	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/custody"
)

const shareTenant, otherTenant = "11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222"

// One address may take a quarter of the places and one tenant half, so there
// is always room for somebody else; whoever leaves makes room again.
func TestTheDoorKeepsRoomForEverybody(t *testing.T) {
	d := newDoor(16)
	enter := func(address, tenant, want string) func() {
		t.Helper()
		leave, full := d.enter(address, tenant)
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
	enter("192.0.2.6", otherTenant, "capacity_busy")
	leave[0]()
	enter("192.0.2.6", otherTenant, "")()
	for _, l := range leave[1:] {
		l()
	}
	if d.count() != 0 || len(d.shares) != 0 {
		t.Fatal("an empty room still counts somebody", d.count(), d.shares)
	}
}

func TestSharesAreCountedByMachineAndNamedTenant(t *testing.T) {
	for remote, want := range map[string]string{
		"192.0.2.7:4711":                    "192.0.2.7",
		"[::ffff:192.0.2.7]:4711":           "192.0.2.7",
		"[2001:db8:1:2:aaaa::1]:4711":       "2001:db8:1:2::/64",
		"[2001:db8:1:2:bbbb:cccc::2]:4712":  "2001:db8:1:2::/64",
		"[fe80::1%en0]:4711":                "fe80::/64",
		"no address, as from a test double": "no address, as from a test double",
	} {
		if got := clientAddress(remote); got != want {
			t.Errorf("%s: %s, want %s", remote, got, want)
		}
	}
	for path, want := range map[string]string{
		"/v1/tenants/" + shareTenant + "/partners/x/files": shareTenant,
		"/v1/tenants/" + shareTenant:                       shareTenant,
		"/v1/shared/" + shareTenant + "/p/forms/f":         shareTenant,
		"/v1/tenants/not-an-id/partners/x/files":           "",
		"/v1/browser/session":                              "",
		"/assets/app.js":                                   "",
		"/":                                                "",
	} {
		if got := pathTenant(path); got != want {
			t.Errorf("%s: %q, want %q", path, got, want)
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
		turns := make(chan struct{}, 1)
		work := &turn{pools: []chan struct{}{turns}}
		if !work.take(t.Context(), time.Second) || len(turns) != 1 {
			t.Fatal("no first turn")
		}
		g := newGate("12345", "67890")
		body := &arrivingBody{ReadCloser: g, ctx: t.Context(), turn: work, left: length}
		got := make(chan []byte, 1)
		go func() {
			data, _ := io.ReadAll(body)
			got <- data
		}()
		<-g.asked
		// Somebody else can be served now, and the body, once here, waits.
		other := &turn{pools: []chan struct{}{turns}}
		if !other.take(t.Context(), time.Second) {
			t.Fatal("a body on its way kept the turn")
		}
		close(g.open)
		select {
		case <-got:
			t.Fatal("the request went on without a turn")
		case <-time.After(50 * time.Millisecond):
		}
		other.giveBack()
		if data := <-got; string(data) != "1234567890" {
			t.Fatalf("body %q", data)
		}
		if len(turns) != 1 {
			t.Fatal("no turn for the work after the body")
		}
		recorder := &statusRecorder{ResponseWriter: httptest.NewRecorder(), turn: work}
		recorder.WriteHeader(http.StatusEarlyHints)
		if len(turns) != 1 {
			t.Fatal("an interim answer ended the turn")
		}
		recorder.WriteHeader(200)
		if len(turns) != 0 {
			t.Fatal("the turn outlived the start of the answer")
		}
		work.arrived(t.Context())
		if len(turns) != 0 {
			t.Fatal("an answered request took another turn")
		}
		// Reading the next part of a file for that answer is work again.
		during := 0
		part := turnReader{ReaderAt: readerAtFunc(func(p []byte, _ int64) (int, error) { during = len(turns); return len(p), nil }), ctx: t.Context(), turn: work}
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
	turns, small := make(chan struct{}, 2), make(chan struct{}, 1)
	in := func() *turn {
		w := &turn{pools: []chan struct{}{turns}}
		if !w.take(t.Context(), time.Second) {
			t.Fatal("no turn")
		}
		return w
	}
	first, second := in(), in()
	if !first.join(t.Context(), small, 0) {
		t.Fatal("a free pool refused")
	}
	if second.join(t.Context(), small, 0) {
		t.Fatal("two in a pool for one")
	}
	if len(turns) != 2 {
		t.Fatal("a refusal cost the turn")
	}
	joined := make(chan bool, 1)
	go func() { joined <- second.join(t.Context(), small, 5*time.Second) }()
	for deadline := time.Now().Add(2 * time.Second); len(turns) != 1; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("a request kept its turn while it waited for the small pool")
		}
	}
	first.answer()
	if !<-joined || len(turns) != 1 || len(small) != 1 {
		t.Fatal("the next in line", len(turns), len(small))
	}
	second.answer()
	if len(turns) != 0 || len(small) != 0 {
		t.Fatal("slots left behind", len(turns), len(small))
	}

	// Waiting ends with the request, and leaves nothing taken.
	holder := in()
	holder.join(t.Context(), small, 0)
	gone, leave := context.WithCancel(t.Context())
	w := in()
	leave()
	if w.join(gone, small, time.Minute) || len(turns) != 1 {
		t.Fatal("a request that ended still waits", len(turns))
	}
	holder.answer()
}

// A crowd of mixed requests on real pools: never more at work than there are
// turns, never more guests than guests' turns, and everybody gets served.
func TestACrowdIsServedInTurn(t *testing.T) {
	turns, guests := make(chan struct{}, turnSlots), make(chan struct{}, guestTurns)
	var working, guesting, mostWorking, mostGuesting atomic.Int32
	raise := func(n, most *atomic.Int32) {
		now := n.Add(1)
		for m := most.Load(); now > m && !most.CompareAndSwap(m, now); m = most.Load() {
		}
	}
	var wg sync.WaitGroup
	for i := range 200 {
		wg.Go(func() {
			w := &turn{pools: []chan struct{}{turns}}
			if !w.take(t.Context(), time.Minute) {
				t.Error("never served")
				return
			}
			guest := i%2 == 0
			if guest && !w.join(t.Context(), guests, time.Minute) {
				t.Error("a guest was never served")
				return
			}
			body := &arrivingBody{ReadCloser: io.NopCloser(iotestSlow{bytes.NewReader(make([]byte, 64))}), ctx: t.Context(), turn: w, left: 64}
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
			w.answer()
		})
	}
	wg.Wait()
	if len(turns) != 0 || len(guests) != 0 || mostWorking.Load() > turnSlots || mostGuesting.Load() > guestTurns {
		t.Fatal("turns", len(turns), "guests", len(guests), "most at work", mostWorking.Load(), "most guests", mostGuesting.Load())
	}
}

// iotestSlow hands out one byte at a time, as a slow line does.
type iotestSlow struct{ r io.Reader }

func (s iotestSlow) Read(p []byte) (int, error) {
	time.Sleep(20 * time.Microsecond)
	return s.r.Read(p[:1])
}

// A limit nobody can work with is refused at the start.
func TestRequestLimitIsChecked(t *testing.T) {
	for limit, valid := range map[int]bool{0: true, MinMaxRequests: true, MaxMaxRequests: true, MinMaxRequests - 1: false, MaxMaxRequests + 1: false, -1: false} {
		s, _ := newServer(&custody.Service{}, nil, Options{BrowserSessionLifetime: time.Minute, MaxRequests: limit})
		if (s != nil) != valid {
			t.Errorf("limit %d: accepted %v", limit, s != nil)
		}
	}
}

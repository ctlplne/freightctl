package accel

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestProbeRTTIgnoresOneLostProbeButSeesAStall(t *testing.T) {
	s := &receiver{o: ReceiveOptions{Tick: time.Second}}
	now := time.Now()
	if s.probeRTT(now) != 0 {
		t.Fatal("no probe yet must mean no delay signal")
	}
	// One retransmitted probe among three is not a queue.
	s.probes = []time.Duration{100 * time.Millisecond, 420 * time.Millisecond, 104 * time.Millisecond}
	if got := s.probeRTT(now); got != 104*time.Millisecond {
		t.Fatalf("median of three: %v", got)
	}
	// Two slow answers out of three are.
	s.probes = []time.Duration{180 * time.Millisecond, 100 * time.Millisecond, 190 * time.Millisecond}
	if got := s.probeRTT(now); got != 180*time.Millisecond {
		t.Fatalf("a growing queue must show: %v", got)
	}
	// A probe outstanding for less than a tick changes nothing (it may be a
	// retransmission); one outstanding for longer is at least that late.
	s.probeStarted.Store(now.Add(-600 * time.Millisecond).UnixNano())
	if got := s.probeRTT(now); got != 180*time.Millisecond {
		t.Fatalf("a probe in flight under a tick: %v", got)
	}
	s.probeStarted.Store(now.Add(-2500 * time.Millisecond).UnixNano())
	if got := s.probeRTT(now); got != 2500*time.Millisecond {
		t.Fatalf("a stalled probe must read as delay: %v", got)
	}
}

func TestReceiveRefusesLooseInputBeforeAnyConnection(t *testing.T) {
	good := ReceiveOptions{Base: "https://files.example.net:8443", Tenant: "11111111-1111-4111-8111-111111111111", Partner: "22222222-2222-4222-8222-222222222222",
		Token: []byte(strings.Repeat("a", 64)), FileID: "33333333-3333-4333-8333-333333333333", Out: "/tmp/x", SegmentSize: 4 << 20, MaxLanes: 8}
	for name, edit := range map[string]func(*ReceiveOptions){
		"http origin":      func(o *ReceiveOptions) { o.Base = "http://files.example.net" },
		"origin with path": func(o *ReceiveOptions) { o.Base = "https://files.example.net/x" },
		"bad file id":      func(o *ReceiveOptions) { o.FileID = "../etc" },
		"short token":      func(o *ReceiveOptions) { o.Token = []byte("x") },
		"no output":        func(o *ReceiveOptions) { o.Out = "" },
		"odd segment":      func(o *ReceiveOptions) { o.SegmentSize = 100000 },
		"huge segment":     func(o *ReceiveOptions) { o.SegmentSize = 16 << 20 },
		"nine lanes":       func(o *ReceiveOptions) { o.MaxLanes = 9 },
		"zero lanes":       func(o *ReceiveOptions) { o.MaxLanes = 0 },
	} {
		o := good
		edit(&o)
		r, err := Receive(context.Background(), o)
		if !errors.Is(err, ErrReceiveInput) || r.Stage != "input" {
			t.Errorf("%s: %v %+v", name, err, r)
		}
	}
}

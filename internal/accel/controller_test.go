package accel

import (
	"testing"
	"time"
)

const ms = time.Millisecond

// path is a toy network: it maps the lane count and tick to what the
// sender would measure.
type path func(lanes, tick int) (goodput float64, rtt, minRTT time.Duration)

func drive(c *Controller, p path, ticks int) (lanes []int, decisions []Decision) {
	c.Step(0, 0, 0, false)
	for i := range ticks {
		g, r, m := p(c.Lanes(), i)
		decisions = append(decisions, c.Step(g, r, m, false))
		lanes = append(lanes, c.Lanes())
	}
	return lanes, decisions
}

func TestControllerStartsWithOneOrdinaryConnection(t *testing.T) {
	c := NewController(8)
	if c.Lanes() != 1 || c.Step(0, 0, 0, false) != DecisionStart || c.Lanes() != 1 {
		t.Fatal("a transfer must start as one ordinary connection")
	}
}

func TestControllerGrowsOnALossyPathWithNoQueue(t *testing.T) {
	// Random loss caps each stream at ~5 Mbit/s; the 100 Mbit/s link is
	// far from full, so RTT stays at the 100 ms propagation delay.
	lossy := func(lanes, _ int) (float64, time.Duration, time.Duration) {
		return float64(lanes) * 5e6 / 8, 101 * ms, 100 * ms
	}
	lanes, _ := drive(NewController(8), lossy, 100)
	if lanes[len(lanes)-1] != 8 {
		t.Fatalf("loss without a queue must reach the lane limit, got %v", lanes)
	}
	for i := 1; i < len(lanes); i++ {
		if lanes[i] > lanes[i-1]+1 {
			t.Fatalf("growth must be one lane at a time, got %v", lanes)
		}
	}
}

func TestControllerShrinksWhenItsOwnLanesFillTheBottleneck(t *testing.T) {
	// Five lanes fill the link; from then on a queue builds in proportion.
	link := func(lanes, _ int) (float64, time.Duration, time.Duration) {
		g := min(float64(lanes)*20e6, 100e6) / 8
		q := time.Duration(max(0, lanes-5)) * 30 * ms
		return g, 100*ms + q, 100 * ms
	}
	lanes, decisions := drive(NewController(8), link, 200)
	peak := 0
	for _, l := range lanes {
		peak = max(peak, l)
	}
	if peak > 7 {
		t.Fatalf("growth past a filled link must be stopped by the queue, got %v", lanes)
	}
	shrunk := false
	for _, d := range decisions {
		shrunk = shrunk || d == DecisionQueueRising || d == DecisionQueueFull
	}
	if !shrunk {
		t.Fatal("a queue the transfer itself built must make it shed lanes")
	}
	for _, l := range lanes[100:] {
		if l < 4 || l > 7 {
			t.Fatalf("steady state must stay near the link's five lanes, got %v", lanes[100:])
		}
	}
}

func TestControllerFallsBackToOneLaneBehindAStandingQueue(t *testing.T) {
	// A competitor's queue appears after the transfer has grown.
	c := NewController(8)
	lossy := func(lanes, _ int) (float64, time.Duration, time.Duration) {
		return float64(lanes) * 5e6 / 8, 101 * ms, 100 * ms
	}
	drive(c, lossy, 100)
	if c.Lanes() != 8 {
		t.Fatal("precondition: grown")
	}
	for range 10 {
		c.Step(40e6/8, 190*ms, 100*ms, false)
	}
	if c.Lanes() != 1 {
		t.Fatalf("a full queue must return the transfer to one connection, got %d", c.Lanes())
	}
	for range 100 {
		c.Step(40e6/8, 190*ms, 100*ms, false)
		if c.Lanes() != 1 {
			t.Fatal("must not grow while the queue stands")
		}
	}
}

func TestControllerDoesNotGrowBesideACompetitorThatWasThereFirst(t *testing.T) {
	// A CUBIC competitor already saws the queue between 40 and 100 ms over a
	// ten second epoch, so the lowest RTT this transfer ever sees already
	// includes 40 ms of queue. The swing still gives the queue away.
	sawtooth := func(lanes, tick int) (float64, time.Duration, time.Duration) {
		phase := tick % 10
		q := 40*ms + time.Duration(phase)*6*ms
		return float64(lanes) * 30e6 / 8, 100*ms + q, 140 * ms
	}
	lanes, _ := drive(NewController(8), sawtooth, 200)
	for _, l := range lanes {
		if l > 2 {
			t.Fatalf("a hidden standing queue must keep the transfer at about one connection, got %v", lanes)
		}
	}
}

func TestControllerStopsGrowingWhenALaneBuysNothing(t *testing.T) {
	// The path is limited elsewhere (CPU, server): two lanes are as fast as
	// eight and no queue forms.
	capped := func(lanes, _ int) (float64, time.Duration, time.Duration) {
		return min(float64(lanes), 2) * 10e6 / 8, 51 * ms, 50 * ms
	}
	lanes, decisions := drive(NewController(8), capped, 120)
	plateau := false
	for _, d := range decisions {
		plateau = plateau || d == DecisionPlateau
	}
	for _, l := range lanes {
		if l > 3 {
			t.Fatalf("lanes that buy nothing must not keep being added, got %v", lanes)
		}
	}
	if !plateau {
		t.Fatal("expected a plateau decision")
	}
}

func TestControllerShedsALaneWhenTheServerIsBusy(t *testing.T) {
	c := NewController(8)
	lossy := func(lanes, _ int) (float64, time.Duration, time.Duration) {
		return float64(lanes) * 5e6 / 8, 101 * ms, 100 * ms
	}
	drive(c, lossy, 60)
	before := c.Lanes()
	if c.Step(40e6/8, 101*ms, 100*ms, true) != DecisionServerBusy || c.Lanes() != before-1 {
		t.Fatal("a server capacity refusal must shed one lane")
	}
}

func TestControllerWithoutADelaySignalStaysOneConnection(t *testing.T) {
	c := NewController(8)
	c.Step(0, 0, 0, false)
	for range 50 {
		if c.Step(50e6/8, 0, 0, false) != DecisionNoDelay || c.Lanes() != 1 {
			t.Fatal("no RTT means no way to tell loss from congestion: one lane")
		}
	}
}

func TestControllerTargetScalesWithThePath(t *testing.T) {
	c := NewController(8)
	c.Step(0, 0, 0, false)
	c.Step(1, 5*ms, 5*ms, false)
	if c.Target() != 10*ms {
		t.Fatalf("short paths use the floor, got %v", c.Target())
	}
	c = NewController(8)
	c.Step(0, 0, 0, false)
	c.Step(1, 200*ms, 200*ms, false)
	if c.Target() != 40*ms {
		t.Fatalf("long paths allow a fifth of the base RTT, got %v", c.Target())
	}
}

func TestControllerStillGrowsWhenLossMakesThroughputNoisy(t *testing.T) {
	// Each tick's throughput swings by up to half either way, as single
	// streams do under random loss; the average still rises per lane.
	seed := uint32(7)
	noisy := func(lanes, _ int) (float64, time.Duration, time.Duration) {
		seed = seed*1664525 + 1013904223
		jitter := 0.5 + float64(seed>>8)/float64(1<<24)
		return float64(lanes) * 3e6 / 8 * jitter, 101 * ms, 100 * ms
	}
	lanes, _ := drive(NewController(8), noisy, 150)
	if lanes[len(lanes)-1] < 6 {
		t.Fatalf("noise must not stop growth on a loss-limited path, got %v", lanes)
	}
}

func TestControllerDoesNotJudgeGrowthWhileTheWorkRunsOut(t *testing.T) {
	// Lanes that have no segment left lower throughput; that must not be
	// read as "the last lane bought nothing", and must not trigger growth.
	c := NewController(8)
	lossy := func(lanes, _ int) (float64, time.Duration, time.Duration) {
		return float64(lanes) * 5e6 / 8, 101 * ms, 100 * ms
	}
	drive(c, lossy, 12)
	before := c.Lanes()
	c.Draining = true
	for range 40 {
		if d := c.Step(1e6/8, 101*ms, 100*ms, false); d != DecisionDraining || c.Lanes() != before {
			t.Fatalf("draining must hold lanes unjudged, got %s at %d lanes (was %d)", d, c.Lanes(), before)
		}
	}
	if d := c.Step(1e6/8, 190*ms, 100*ms, false); d != DecisionQueueFull {
		t.Fatalf("a queue must still shed lanes while draining, got %s", d)
	}
}

func TestControllerIsNotFooledBySlowStartAfterEachNewLane(t *testing.T) {
	// Measured on the netem link at 100 ms and 1% loss: each new lane's
	// slow start lifts total throughput by about two lanes' worth for a few
	// seconds, then it decays to ~2 Mbit/s per lane. A baseline taken
	// inside that transient made later lanes look useless.
	since, last := 0, 0
	transient := func(lanes, _ int) (float64, time.Duration, time.Duration) {
		if lanes != last {
			since, last = 0, lanes
		}
		since++
		boost := 0.0
		if since <= 6 {
			boost = 4e6 * float64(7-since) / 6
		}
		return (float64(lanes)*2e6 + boost) / 8, 103 * ms, 100 * ms
	}
	lanes, decisions := drive(NewController(8), transient, 110)
	for _, d := range decisions {
		if d == DecisionPlateau {
			t.Fatalf("a real per-lane gain behind a slow-start transient was judged a plateau: %v", lanes)
		}
	}
	if lanes[len(lanes)-1] != 8 {
		t.Fatalf("must reach the lane limit, got %v", lanes)
	}
}

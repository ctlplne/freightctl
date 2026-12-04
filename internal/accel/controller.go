// Package accel sends one file into a segmented upload session over several
// TLS connections at once, and decides how many connections to use from what
// the network says.
//
// Why more than one connection: one TCP connection on a long, lossy path is
// held back by its own loss recovery. Each lost packet halves its sending
// window and the window grows back only one packet per round trip, so at
// 100 ms and 1% random loss one stream moves a few Mbit/s on a link that
// could carry a hundred. Several ordinary streams recover in parallel.
//
// Why not always many: when the link itself is full, more streams just take
// bandwidth from everyone else on it. A full link shows up as a queue at the
// bottleneck, and a queue shows up as round-trip time above the path's
// minimum. Random loss does not build a queue; congestion does. So the
// controller adds a lane only while the queueing delay stays small and each
// added lane still buys real throughput, and it sheds lanes as soon as the
// queue grows. Against a competing flow that fills the queue, it falls back
// to one ordinary TCP connection, which is a fair share by TCP's own rules.
//
// A competitor that was already filling the queue before this transfer
// started hides the path's true minimum RTT. Loss-based competitors (Reno,
// CUBIC) still give themselves away: their window saws up and down, so the
// RTT they cause swings by tens of milliseconds, while random loss leaves RTT
// flat. The controller therefore counts the RTT swing over its recent window
// as queueing too, and must see a calm window before it may grow.
//
// Every lane is a normal kernel TCP connection with its normal congestion
// control. Nothing here paces, ignores loss or bypasses the kernel.
package accel

import (
	"slices"
	"time"
)

// Decision says why the lane count changed or held at one tick.
type Decision string

const (
	DecisionStart       Decision = "start"
	DecisionProbeUp     Decision = "probe_up"
	DecisionHold        Decision = "hold"
	DecisionSettle      Decision = "settle"
	DecisionPlateau     Decision = "plateau"
	DecisionQueueRising Decision = "queue_rising"
	DecisionQueueFull   Decision = "queue_full"
	DecisionServerBusy  Decision = "server_busy"
	DecisionNoDelay     Decision = "no_delay_signal"
	DecisionDraining    Decision = "draining"
)

// Controller is the pure lane-count rule; it holds no sockets or clocks.
type Controller struct {
	Min, Max int
	// Floor and Fraction set the queueing-delay target: the larger of Floor
	// and Fraction of the base RTT. Queueing above it means the bottleneck
	// is filling, so this transfer must stop growing.
	Floor    time.Duration
	Fraction float64
	// Settle is the number of ticks a change needs before it is judged; a
	// period must last twice that before it can be the baseline for growth.
	Settle int
	// Gain is the share of one lane's average throughput that a newly added
	// lane must add for growth to continue.
	Gain float64
	// Backoff is how many ticks to stay put after growth stopped paying.
	Backoff int
	// Window is how many ticks of RTT samples judge the swing; Warmup is how
	// many samples must exist (after start or any shrink) before growth.
	Window, Warmup int
	// Draining is set by the sender for a tick in which some lane had no
	// segment left to send. Throughput then falls because the work is
	// running out, not because the path is full, so no growth is judged.
	Draining bool

	lanes     int
	base      time.Duration
	since     int
	grew      bool
	before    float64
	beforeN   int
	plateau   int
	misses    int
	rates     []float64
	started   bool
	lastQueue time.Duration
	samples   []time.Duration
}

// NewController returns the default rule for at most max lanes.
func NewController(max int) *Controller {
	if max < 1 {
		max = 1
	}
	return &Controller{Min: 1, Max: max, Floor: 10 * time.Millisecond, Fraction: 0.2, Settle: 5, Gain: 0.25, Backoff: 8, Window: 20, Warmup: 5}
}

// Lanes is the current lane count.
func (c *Controller) Lanes() int {
	if !c.started {
		return c.Min
	}
	return c.lanes
}

// Base is the smallest RTT seen so far: the path without a queue.
func (c *Controller) Base() time.Duration { return c.base }

// Queue is the queueing delay judged at the last tick.
func (c *Controller) Queue() time.Duration { return c.lastQueue }

// Target is the queueing delay above which the transfer stops growing.
func (c *Controller) Target() time.Duration {
	t := time.Duration(float64(c.base) * c.Fraction)
	if t < c.Floor {
		return c.Floor
	}
	return t
}

// Step judges one tick. goodput is bytes/second sent by all lanes in the
// tick that the network delivered (raw, not smoothed: the controller
// averages over whole periods between lane changes, which random loss makes
// necessary); rtt and minRTT are the lanes' current smoothed and lowest RTT
// (zero when the platform cannot say); busy is true when the server refused
// a body for capacity since the last tick.
func (c *Controller) Step(goodput float64, rtt, minRTT time.Duration, busy bool) Decision {
	if !c.started {
		c.started, c.lanes = true, c.Min
		return DecisionStart
	}
	c.since++
	c.rates = append(c.rates, goodput)
	if minRTT > 0 && (c.base == 0 || minRTT < c.base) {
		c.base = minRTT
	}
	if rtt > 0 && (c.base == 0 || rtt < c.base) {
		c.base = rtt
	}
	if busy {
		return c.shrink(c.lanes-1, DecisionServerBusy)
	}
	if rtt <= 0 || c.base <= 0 {
		// Without a delay signal there is no way to tell loss from
		// congestion, so the transfer stays one ordinary connection.
		return c.shrink(c.Min, DecisionNoDelay)
	}
	if c.samples = append(c.samples, rtt); len(c.samples) > c.Window {
		c.samples = c.samples[1:]
	}
	low, high := c.samples[0], c.samples[0]
	for _, v := range c.samples {
		low, high = min(low, v), max(high, v)
	}
	c.lastQueue = max(rtt-c.base, high-low)
	target := c.Target()
	if c.lastQueue > 2*target {
		return c.shrink(c.lanes/2, DecisionQueueFull)
	}
	if c.lastQueue > target {
		return c.shrink(c.lanes-1, DecisionQueueRising)
	}
	if c.Draining {
		// Fewer segments remain than lanes: an idle lane says nothing about
		// the path, so any probe in progress is abandoned unjudged.
		c.grew, c.rates = false, c.rates[:0]
		return DecisionDraining
	}
	if c.since < c.Settle || len(c.samples) < c.Warmup {
		return DecisionSettle
	}
	if c.plateau > 0 {
		c.plateau--
		return DecisionPlateau
	}
	if c.grew {
		// The added lane must have bought at least Gain of an average
		// lane's throughput; otherwise the path is limited elsewhere (the
		// link, the server, the CPU) and more lanes only add contention.
		// A new connection's slow start inflates the first seconds, so an
		// evident gain is accepted early, but "it bought nothing" is only
		// concluded from the ticks after that transient. Medians keep one
		// lucky or unlucky second from deciding either way.
		need := c.before * (1 + c.Gain/float64(c.beforeN))
		switch {
		case c.since >= c.Settle && median(c.rates[1:]) >= need:
		case c.since < 3*c.Settle:
			return DecisionSettle
		case median(c.rates[c.Settle:]) < need:
			// Give the useless lane back, and wait longer after each probe
			// in a row that found nothing (up to 8x Backoff ticks).
			c.grew = false
			c.lanes, c.since, c.rates = c.beforeN, 0, c.rates[:0]
			c.plateau = c.Backoff << min(c.misses, 3)
			c.misses++
			return DecisionPlateau
		}
		c.grew, c.misses = false, 0
	}
	// The next probe's baseline must itself be past its transient, or a
	// fresh lane's slow start would set a bar the steady path cannot meet.
	if c.since < 2*c.Settle {
		return DecisionSettle
	}
	if c.lanes >= c.Max {
		return DecisionHold
	}
	c.before, c.beforeN, c.grew = median(c.rates[c.Settle:]), c.lanes, true
	c.lanes++
	c.since, c.rates = 0, c.rates[:0]
	return DecisionProbeUp
}

func median(v []float64) float64 {
	if len(v) == 0 {
		return 0
	}
	s := slices.Clone(v)
	slices.Sort(s)
	if len(s)%2 == 1 {
		return s[len(s)/2]
	}
	return (s[len(s)/2-1] + s[len(s)/2]) / 2
}

func (c *Controller) shrink(to int, why Decision) Decision {
	if to < c.Min {
		to = c.Min
	}
	c.grew = false
	if to < c.lanes {
		c.lanes = to
		c.since, c.rates = 0, c.rates[:0]
	}
	// Judge the path afresh: old samples would keep reporting the swing
	// this shrink was meant to remove, and growth waits for a calm Warmup.
	c.samples = c.samples[:0]
	return why
}

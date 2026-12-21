package accel

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/store"
)

// MaxLanes matches the server's per-credential lane limit.
const MaxLanes = 8

// Options names one file, one destination and one server.
type Options struct {
	// Base is the https origin of the freightctl listener.
	Base, Tenant, Partner string
	Token                 []byte
	// CAPEM is an optional PEM bundle trusted in addition to system roots.
	CAPEM []byte
	// File is read with ReadAt; Size and SHA256 describe it exactly.
	File   io.ReaderAt
	Size   int64
	SHA256 string
	// Path is the destination path for a new session; Resume names an
	// existing segmented session instead.
	Path, Resume string
	// ExpectedRevision, for a new session, makes it replace exactly that
	// revision of Path or nothing (the server answers revision_conflict);
	// nil creates a new file only.
	ExpectedRevision *int64
	// OnSession, if set, is told the session ID once the server has created
	// or confirmed it and before any segment moves, so a caller can record
	// it and continue the session after a crash. An error stops the run.
	OnSession   func(id string) error
	SegmentSize int64
	MaxLanes    int
	// Tick is how often the controller judges the path (default 1s).
	Tick time.Duration
	// OnSample, if set, sees every tick as it happens.
	OnSample func(Sample)
}

// Sample is one controller tick, kept in the result as the run's timeline.
type Sample struct {
	AtMillis    int64    `json:"at_ms"`
	Lanes       int      `json:"lanes"`
	Goodput     float64  `json:"sent_bits_per_second"`
	RTTMillis   float64  `json:"rtt_ms"`
	BaseMillis  float64  `json:"base_rtt_ms"`
	QueueMillis float64  `json:"queue_ms"`
	Decision    Decision `json:"decision"`
	Held        int64    `json:"held_bytes"`
}

// Result is what one run proved. Result is "accepted" only when the server
// answered the completion with an accepted file of exactly these bytes.
type Result struct {
	Result      string   `json:"result"`
	Stage       string   `json:"failed_stage,omitempty"`
	Refusal     string   `json:"refusal,omitempty"`
	UploadID    string   `json:"upload_id,omitempty"`
	FileID      string   `json:"file_id,omitempty"`
	Acceptance  string   `json:"acceptance,omitempty"`
	Size        int64    `json:"size_bytes"`
	SHA256      string   `json:"sha256"`
	SegmentSize int64    `json:"segment_size"`
	Segments    int      `json:"segments"`
	Sent        int      `json:"segments_sent"`
	Skipped     int      `json:"segments_already_held"`
	Retries     int      `json:"segment_retries"`
	Busy        int      `json:"server_busy_answers"`
	Seconds     float64  `json:"seconds"`
	Goodput     float64  `json:"goodput_bits_per_second"`
	RTTSource   string   `json:"rtt_source"`
	BaseMillis  float64  `json:"base_rtt_ms"`
	MaxQueue    float64  `json:"max_queue_ms"`
	MaxLanes    int      `json:"max_lanes"`
	PeakLanes   int      `json:"peak_lanes"`
	MeanLanes   float64  `json:"mean_lanes"`
	Timeline    []Sample `json:"timeline"`
}

var ErrInput = errors.New("accelerated upload needs an https origin, tenant and partner UUIDs, a 64-character token, a file with its exact size and SHA-256, a destination path or session to resume, a segment size of 64 KiB multiples up to 8 MiB, and 1 to 8 lanes")

type refusal struct{ stage, code string }

func (r *refusal) Error() string { return r.stage + ": " + r.code }

type sender struct {
	o      Options
	prefix string
	newT   func(dial func(context.Context, string, string) (net.Conn, error)) *http.Transport
	ctrl   *Controller
	result *Result
	id     string

	mu       sync.Mutex
	cond     *sync.Cond
	queue    []int64
	inflight int
	active   int
	fatal    error
	tries    map[int64]int
	held     int64

	sent    atomic.Int64
	busy    atomic.Bool
	starved bool
	lanes   []*lane
}

// kernelState is what the kernel says about one lane's connection: its
// smoothed and lowest RTT, and the bytes written to it that the peer has
// not yet acknowledged. Counting written bytes alone would credit a whole
// send buffer as delivered the moment it is filled.
type kernelState struct {
	SRTT, MinRTT time.Duration
	Queued       int64
	OK           bool
}

type lane struct {
	n      int
	client *http.Client
	conn   atomic.Pointer[net.TCPConn]
	buf    []byte
}

// Send moves one file into a segmented upload session and completes it.
// The returned Result always says how far it got; error is non-nil unless
// the server accepted exactly these bytes.
func Send(ctx context.Context, o Options) (*Result, error) {
	r := &Result{Result: "failed", Size: o.Size, SHA256: o.SHA256, SegmentSize: o.SegmentSize, MaxLanes: o.MaxLanes, RTTSource: rttSource, Timeline: []Sample{}}
	u, err := url.Parse(o.Base)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" ||
		!store.ValidID(o.Tenant) || !store.ValidID(o.Partner) || len(o.Token) != 64 || o.File == nil || o.Size < 0 || len(o.SHA256) != 64 ||
		o.SegmentSize < custody.MinUploadChunk || o.SegmentSize > custody.MaxUploadChunk || o.SegmentSize%custody.MinUploadChunk != 0 || o.Size > 4096*o.SegmentSize ||
		o.MaxLanes < 1 || o.MaxLanes > MaxLanes || (o.Path == "") == (o.Resume == "") || o.Resume != "" && !store.ValidID(o.Resume) ||
		o.ExpectedRevision != nil && (o.Resume != "" || *o.ExpectedRevision < 1) {
		r.Stage, r.Refusal = "input", "invalid_input"
		return r, ErrInput
	}
	if o.Tick <= 0 {
		o.Tick = time.Second
	}
	newT, err := laneTransports(o.CAPEM)
	if err != nil {
		r.Stage, r.Refusal = "input", "invalid_ca_bundle"
		return r, err
	}
	s := &sender{o: o, result: r, prefix: strings.TrimSuffix(o.Base, "/") + "/v1/tenants/" + o.Tenant + "/partners/" + o.Partner, tries: map[int64]int{}, ctrl: NewController(o.MaxLanes), newT: newT}
	s.cond = sync.NewCond(&s.mu)
	start := time.Now()
	defer func() {
		r.Seconds = time.Since(start).Seconds()
		if r.Seconds > 0 {
			r.Goodput = float64(r.Size) * 8 / r.Seconds
		}
		var sum float64
		for _, t := range r.Timeline {
			sum += float64(t.Lanes)
			r.PeakLanes = max(r.PeakLanes, t.Lanes)
			r.MaxQueue = max(r.MaxQueue, t.QueueMillis)
		}
		if len(r.Timeline) > 0 {
			r.MeanLanes = sum / float64(len(r.Timeline))
		}
		r.BaseMillis = millis(s.ctrl.Base())
		for _, l := range s.lanes {
			l.client.CloseIdleConnections()
		}
	}()
	control := s.newLane(-1)
	view, err := s.open(ctx, control)
	if err != nil {
		return r, err
	}
	r.UploadID = view.ID
	if o.OnSession != nil {
		if err = o.OnSession(view.ID); err != nil {
			r.Stage, r.Refusal = "session", "not_recorded"
			return r, err
		}
	}
	if view.State == "open" {
		if err = s.transfer(ctx, view); err != nil {
			return r, err
		}
	} else if view.State != "completed" {
		r.Stage, r.Refusal = "resume", "session_"+view.State
		return r, &refusal{"resume", "session_" + view.State}
	}
	return r, s.complete(ctx, control)
}

// laneTransports returns a constructor for one lane's transport: TLS 1.3
// with the system roots plus capem, and exactly one TCP connection speaking
// HTTP/1.1. HTTP/2 would multiplex every lane onto one connection and one
// congestion window, which is the very limit lanes exist to avoid.
func laneTransports(capem []byte) (func(dial func(context.Context, string, string) (net.Conn, error)) *http.Transport, error) {
	cfg := secure.TLSConfig()
	if len(capem) > 0 {
		var err error
		if cfg, err = secure.TLSConfigWithRoots(capem); err != nil {
			return nil, err
		}
	}
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	return func(dial func(context.Context, string, string) (net.Conn, error)) *http.Transport {
		return &http.Transport{TLSClientConfig: cfg.Clone(), Protocols: protocols, DialContext: dial, Proxy: nil, DisableCompression: true,
			MaxConnsPerHost: 1, MaxIdleConnsPerHost: 1, IdleConnTimeout: 90 * time.Second, TLSHandshakeTimeout: 30 * time.Second, ResponseHeaderTimeout: 120 * time.Second}
	}, nil
}

// newLaneClient makes one lane: an HTTP client over exactly one connection,
// which it remembers so the kernel can be asked about it.
func newLaneClient(n int, newT func(dial func(context.Context, string, string) (net.Conn, error)) *http.Transport) *lane {
	l := &lane{n: n}
	dialer := &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}
	l.client = &http.Client{Transport: newT(func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := dialer.DialContext(ctx, network, addr)
		if tc, ok := c.(*net.TCPConn); ok && err == nil {
			l.conn.Store(tc)
		}
		return c, err
	}), CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return l
}

func millis(d time.Duration) float64 { return float64(d) / float64(time.Millisecond) }

func (s *sender) newLane(n int) *lane {
	l := newLaneClient(n, s.newT)
	s.lanes = append(s.lanes, l)
	return l
}

func (s *sender) call(ctx context.Context, l *lane, method, path string, headers map[string]string, body io.Reader, size int64, out any) (int, string, error) {
	req, err := http.NewRequestWithContext(ctx, method, s.prefix+path, body)
	if err != nil {
		return 0, "", err
	}
	if body != nil {
		req.ContentLength = size
	}
	req.Header.Set("Authorization", "Bearer "+string(s.o.Token))
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := l.client.Do(req)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
	if err != nil {
		return resp.StatusCode, "", err
	}
	if resp.StatusCode/100 != 2 {
		var e struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(data, &e) != nil || e.Error == "" {
			e.Error = "http_" + strconv.Itoa(resp.StatusCode)
		}
		return resp.StatusCode, e.Error, nil
	}
	if out != nil && json.Unmarshal(data, out) != nil {
		return resp.StatusCode, "invalid_server_response", nil
	}
	return resp.StatusCode, "", nil
}

// open creates the session or reads the one being resumed, and checks the
// server describes exactly this file.
func (s *sender) open(ctx context.Context, l *lane) (*custody.UploadView, error) {
	var view custody.UploadView
	stage := "create"
	if s.o.Resume != "" {
		stage = "resume"
		status, code, err := s.call(ctx, l, http.MethodGet, "/uploads/"+s.o.Resume, nil, nil, 0, &view)
		if err != nil {
			s.result.Stage, s.result.Refusal = stage, "connection"
			return nil, err
		}
		if status != http.StatusOK || code != "" {
			s.result.Stage, s.result.Refusal = stage, code
			return nil, &refusal{stage, code}
		}
	} else {
		nonce := make([]byte, 8)
		secure.FillRandom(nonce)
		segment := s.o.SegmentSize
		body, _ := json.Marshal(custody.CreateUpload{Path: s.o.Path, Size: s.o.Size, SHA256: s.o.SHA256, ExpectedRevision: s.o.ExpectedRevision, SegmentSize: &segment})
		var created custody.UploadResult
		status, code, err := s.call(ctx, l, http.MethodPost, "/uploads", map[string]string{"Content-Type": "application/json", "Idempotency-Key": fmt.Sprintf("accel-create-%x", nonce)}, bytes.NewReader(body), int64(len(body)), &created)
		if err != nil {
			s.result.Stage, s.result.Refusal = stage, "connection"
			return nil, err
		}
		if status != http.StatusCreated || code != "" {
			s.result.Stage, s.result.Refusal = stage, code
			return nil, &refusal{stage, code}
		}
		view = created.Upload
	}
	if !store.ValidID(view.ID) || s.o.Resume != "" && view.ID != s.o.Resume || view.ExpectedSize != s.o.Size || view.ExpectedSHA256 != s.o.SHA256 || view.SegmentSize != s.o.SegmentSize {
		s.result.Stage, s.result.Refusal = stage, "session_describes_other_bytes"
		return nil, &refusal{stage, "session_describes_other_bytes"}
	}
	s.id = view.ID
	return &view, nil
}

// transfer sends every segment the server does not hold yet.
func (s *sender) transfer(ctx context.Context, view *custody.UploadView) error {
	held := func(off int64) bool {
		for _, r := range view.Received {
			if off >= r.Start && off < r.End {
				return true
			}
		}
		return false
	}
	for off := int64(0); off < s.o.Size; off += s.o.SegmentSize {
		s.result.Segments++
		if held(off) {
			s.result.Skipped++
			s.held += custody.SegmentLength(s.o.SegmentSize, s.o.Size, off)
			continue
		}
		s.queue = append(s.queue, off)
	}
	if len(s.queue) == 0 {
		return nil
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	s.ctrl.Step(0, 0, 0, false)
	s.active = s.ctrl.Lanes()
	var wg sync.WaitGroup
	for n := range s.o.MaxLanes {
		l := s.newLane(n)
		l.buf = make([]byte, s.o.SegmentSize)
		wg.Add(1)
		go func() {
			defer wg.Done()
			s.run(ctx, l)
		}()
	}
	ticks := make(chan struct{})
	go func() {
		defer close(ticks)
		s.tick(ctx)
	}()
	// Wake parked lanes if the caller gives up.
	stop := context.AfterFunc(ctx, func() {
		s.mu.Lock()
		s.cond.Broadcast()
		s.mu.Unlock()
	})
	defer stop()
	wg.Wait()
	cancel()
	<-ticks
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fatal != nil {
		return s.fatal
	}
	if len(s.queue) > 0 || s.inflight > 0 {
		s.result.Stage, s.result.Refusal = "segments", "interrupted"
		return &refusal{"segments", "interrupted"}
	}
	return nil
}

// next blocks until this lane may send a segment, and returns it; false
// means the work is finished, failed or cancelled.
func (s *sender) next(ctx context.Context, l *lane) (int64, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for {
		if s.fatal != nil || ctx.Err() != nil || len(s.queue) == 0 && s.inflight == 0 {
			s.cond.Broadcast()
			return 0, false
		}
		if l.n < s.active && len(s.queue) > 0 {
			off := s.queue[0]
			s.queue = s.queue[1:]
			s.inflight++
			return off, true
		}
		if l.n < s.active {
			// An active lane with nothing to send: the work is running out.
			s.starved = true
		}
		s.cond.Wait()
	}
}

func (s *sender) done(off int64, retry bool, fatal error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.inflight--
	switch {
	case fatal != nil:
		if s.fatal == nil {
			s.fatal = fatal
			var rf *refusal
			if errors.As(fatal, &rf) {
				s.result.Stage, s.result.Refusal = rf.stage, rf.code
			}
		}
	case retry:
		s.queue = append(s.queue, off)
		s.result.Retries++
	default:
		s.result.Sent++
		s.held += custody.SegmentLength(s.o.SegmentSize, s.o.Size, off)
	}
	s.cond.Broadcast()
}

const maxSegmentTries = 8

func (s *sender) run(ctx context.Context, l *lane) {
	for {
		off, ok := s.next(ctx, l)
		if !ok {
			return
		}
		retry, wait, err := s.segment(ctx, l, off)
		if retry {
			s.mu.Lock()
			s.tries[off]++
			exhausted := s.tries[off] >= maxSegmentTries
			s.mu.Unlock()
			if exhausted {
				err, retry = &refusal{"segments", "segment_retries_exhausted"}, false
			}
		}
		s.done(off, retry, err)
		if wait > 0 {
			select {
			case <-ctx.Done():
			case <-time.After(wait):
			}
		}
	}
}

type counted struct {
	r io.Reader
	n *atomic.Int64
}

func (c counted) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n.Add(int64(n))
	return n, err
}

// segment sends one aligned segment. It reads the bytes from the file at
// send time, so a file that changed underneath fails the final whole-file
// check instead of being accepted.
func (s *sender) segment(ctx context.Context, l *lane, off int64) (retry bool, wait time.Duration, err error) {
	size := custody.SegmentLength(s.o.SegmentSize, s.o.Size, off)
	buf := l.buf[:size]
	if n, readErr := s.o.File.ReadAt(buf, off); int64(n) != size || readErr != nil && !errors.Is(readErr, io.EOF) {
		return false, 0, &refusal{"read", "local_file_changed"}
	}
	digest := secure.Digest(buf)
	var out custody.UploadResult
	status, code, err := s.call(ctx, l, http.MethodPatch, "/uploads/"+s.id, map[string]string{
		"Upload-Offset": strconv.FormatInt(off, 10), "X-File-Size": strconv.FormatInt(size, 10), "X-Content-SHA256": digest,
		"Idempotency-Key": fmt.Sprintf("accel-%s-%d", s.id, off), "Content-Type": "application/octet-stream",
	}, counted{bytes.NewReader(buf), &s.sent}, size, &out)
	switch {
	case err != nil:
		if ctx.Err() != nil {
			return true, 0, nil
		}
		// A broken connection is retried on a fresh one after a pause.
		l.client.CloseIdleConnections()
		return true, time.Second, nil
	case status == http.StatusOK && code == "" && out.Upload.ID == s.id:
		return false, 0, nil
	case status == http.StatusServiceUnavailable && (code == "upload_capacity_busy" || code == "upload_lanes_busy" || code == "capacity_busy"):
		s.busy.Store(true)
		s.mu.Lock()
		s.result.Busy++
		s.mu.Unlock()
		return true, time.Second, nil
	case status >= 500 || status == http.StatusTooManyRequests:
		return true, 2 * time.Second, nil
	default:
		return false, 0, &refusal{"segments", code}
	}
}

// tick runs the controller once per Tick until the transfer ends.
func (s *sender) tick(ctx context.Context) {
	t := time.NewTicker(s.o.Tick)
	defer t.Stop()
	start, last := time.Now(), time.Now()
	var lastDelivered int64
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			s.mu.Lock()
			active, starved := s.active, s.starved
			s.starved = false
			s.mu.Unlock()
			var rtts []time.Duration
			var low time.Duration
			var held int64
			for _, l := range s.lanes {
				c := l.conn.Load()
				if c == nil {
					continue
				}
				st := tcpState(c)
				if !st.OK {
					continue
				}
				// Every lane's unacknowledged bytes count, active or not:
				// a lane being shed may still be finishing its segment.
				held += st.Queued
				// Only active segment lanes judge the path: an idle
				// connection's RTT is frozen at its last exchange, and the
				// control connection (lane -1) carries no segments.
				if l.n < 0 || l.n >= active {
					continue
				}
				rtts = append(rtts, st.SRTT)
				if st.MinRTT > 0 && (low == 0 || st.MinRTT < low) {
					low = st.MinRTT
				}
			}
			delivered := s.sent.Load() - held
			rate := float64(max(0, delivered-lastDelivered)) / now.Sub(last).Seconds()
			lastDelivered, last = max(lastDelivered, delivered), now
			var rtt time.Duration
			if len(rtts) > 0 {
				slices.Sort(rtts)
				rtt = rtts[len(rtts)/2]
			}
			s.ctrl.Draining = starved
			decision := s.ctrl.Step(rate, rtt, low, s.busy.Swap(false))
			s.mu.Lock()
			s.active = s.ctrl.Lanes()
			sample := Sample{AtMillis: now.Sub(start).Milliseconds(), Lanes: s.active, Goodput: rate * 8, RTTMillis: millis(rtt), BaseMillis: millis(s.ctrl.Base()), QueueMillis: millis(s.ctrl.Queue()), Decision: decision, Held: s.held}
			// The timeline is bounded: a day at one tick per second.
			if len(s.result.Timeline) < 86400 {
				s.result.Timeline = append(s.result.Timeline, sample)
			}
			s.cond.Broadcast()
			s.mu.Unlock()
			if s.o.OnSample != nil {
				s.o.OnSample(sample)
			}
		}
	}
}

// complete asks the server to assemble and verify the whole file. Only its
// answer with an accepted file of exactly these bytes counts as success.
func (s *sender) complete(ctx context.Context, l *lane) error {
	var out custody.UploadResult
	status, code, err := s.call(ctx, l, http.MethodPost, "/uploads/"+s.id+"/complete", map[string]string{"Idempotency-Key": "accel-complete-" + s.id}, nil, 0, &out)
	if err != nil {
		s.result.Stage, s.result.Refusal = "complete", "connection"
		return err
	}
	if status != http.StatusOK || code != "" {
		s.result.Stage, s.result.Refusal = "complete", code
		return &refusal{"complete", code}
	}
	if out.File == nil || out.File.SHA256 != s.o.SHA256 || out.File.Size != s.o.Size || out.Upload.State != "completed" {
		s.result.Stage, s.result.Refusal = "complete", "acceptance_mismatch"
		return &refusal{"complete", "acceptance_mismatch"}
	}
	s.result.Result, s.result.FileID, s.result.Acceptance = "accepted", out.File.ID, out.Acceptance
	s.result.Stage, s.result.Refusal = "", ""
	return nil
}

// HashFile returns a file's size and SHA-256 by one sequential read.
func HashFile(f *os.File) (int64, string, error) {
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return 0, "", err
	}
	h := secure.NewDigest()
	n, err := io.Copy(h, f)
	if err != nil {
		return 0, "", err
	}
	return n, fmt.Sprintf("%x", h.Sum(nil)), nil
}

package accel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/durablefs"
	"github.com/ctlplne/freightctl/internal/store"
)

// A download is written to Out+PartialSuffix, with the list of segments
// already on disk in Out+JournalSuffix, and becomes Out only once the whole
// file's SHA-256 matches the server's. Out never holds partial bytes.
const (
	PartialSuffix = ".freightctl-partial"
	JournalSuffix = ".freightctl-partial.json"
	// MaxReceiveSegments bounds the journal (and the work list): 16,384
	// segments is 64 GiB at the default 4 MiB, 128 GiB at 8 MiB.
	MaxReceiveSegments = 16384
	probeSource        = "https_probe"
	probesPerTick      = 3
)

// ReceiveOptions names one stored file revision and one local destination.
type ReceiveOptions struct {
	// Base is the https origin of the freightctl listener.
	Base, Tenant, Partner string
	Token                 []byte
	// CAPEM is an optional PEM bundle trusted in addition to system roots.
	CAPEM  []byte
	FileID string
	// Out is the final local path. It must not exist; it appears only when
	// every byte is verified.
	Out string
	// Resume continues the partial download left at Out by an earlier run.
	Resume      bool
	SegmentSize int64
	MaxLanes    int
	// Tick is how often the controller judges the path (default 1s).
	Tick time.Duration
	// OnSample, if set, sees every tick as it happens. Its goodput is the
	// bytes this receiver read from its lanes.
	OnSample func(Sample)
}

// ReceiveResult is what one run proved. Result is "verified" only when Out
// holds exactly the bytes whose SHA-256 the server stated for the revision.
type ReceiveResult struct {
	Result      string   `json:"result"`
	Stage       string   `json:"failed_stage,omitempty"`
	Refusal     string   `json:"refusal,omitempty"`
	FileID      string   `json:"file_id"`
	Out         string   `json:"out"`
	Size        int64    `json:"size_bytes"`
	SHA256      string   `json:"sha256,omitempty"`
	SegmentSize int64    `json:"segment_size"`
	Segments    int      `json:"segments"`
	Received    int      `json:"segments_received"`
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

var ErrReceiveInput = errors.New("accelerated download needs an https origin, tenant, partner and file UUIDs, a 64-character token, an output path that does not exist, a segment size of 64 KiB multiples up to 8 MiB, and 1 to 8 lanes")

// journal is the on-disk record of which segments of the partial file are
// already written and flushed.
type journal struct {
	Schema      int     `json:"schema_version"`
	FileID      string  `json:"file_id"`
	Size        int64   `json:"size"`
	SHA256      string  `json:"sha256"`
	ETag        string  `json:"etag"`
	SegmentSize int64   `json:"segment_size"`
	Done        []int64 `json:"segments_done"`
}

type receiver struct {
	o      ReceiveOptions
	path   string
	ctrl   *Controller
	result *ReceiveResult
	file   *os.File
	j      journal

	mu       sync.Mutex
	cond     *sync.Cond
	queue    []int64
	inflight int
	active   int
	fatal    error
	tries    map[int64]int
	starved  bool
	lanes    []*lane

	recv atomic.Int64
	busy atomic.Bool

	probeMu      sync.Mutex
	probes       []time.Duration
	probeStarted atomic.Int64
}

// Receive downloads one file revision over up to MaxLanes ranged requests,
// each on its own TCP connection, and leaves it at o.Out only when its
// SHA-256 matches. The returned result always says how far it got.
func Receive(ctx context.Context, o ReceiveOptions) (*ReceiveResult, error) {
	r := &ReceiveResult{Result: "failed", FileID: o.FileID, Out: o.Out, SegmentSize: o.SegmentSize, MaxLanes: o.MaxLanes, RTTSource: probeSource, Timeline: []Sample{}}
	u, err := url.Parse(o.Base)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" ||
		!store.ValidID(o.Tenant) || !store.ValidID(o.Partner) || !store.ValidID(o.FileID) || len(o.Token) != 64 || o.Out == "" ||
		o.SegmentSize < custody.MinUploadChunk || o.SegmentSize > custody.MaxUploadChunk || o.SegmentSize%custody.MinUploadChunk != 0 ||
		o.MaxLanes < 1 || o.MaxLanes > MaxLanes {
		r.Stage, r.Refusal = "input", "invalid_input"
		return r, ErrReceiveInput
	}
	if o.Tick <= 0 {
		o.Tick = time.Second
	}
	newT, err := laneTransports(o.CAPEM)
	if err != nil {
		r.Stage, r.Refusal = "input", "invalid_ca_bundle"
		return r, err
	}
	s := &receiver{o: o, result: r, path: strings.TrimSuffix(o.Base, "/") + "/v1/tenants/" + o.Tenant + "/partners/" + o.Partner + "/files/" + o.FileID,
		tries: map[int64]int{}, ctrl: NewController(o.MaxLanes)}
	s.cond = sync.NewCond(&s.mu)
	start := time.Now()
	control := newLaneClient(-1, newT)
	s.lanes = append(s.lanes, control)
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
		if s.file != nil {
			s.file.Close()
		}
	}()
	if err = s.describe(ctx, control); err != nil {
		return r, err
	}
	if err = s.prepare(); err != nil {
		return r, err
	}
	if err = s.transfer(ctx, newT); err != nil {
		return r, err
	}
	return r, s.finish()
}

func (s *receiver) fail(stage, code string) error {
	s.result.Stage, s.result.Refusal = stage, code
	return &refusal{stage, code}
}

// errorCode reads a freightctl error answer, or names the status.
func errorCode(resp *http.Response) string {
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	var e struct {
		Error string `json:"error"`
	}
	if json.Unmarshal(data, &e) != nil || e.Error == "" {
		return "http_" + strconv.Itoa(resp.StatusCode)
	}
	return e.Error
}

func (s *receiver) get(ctx context.Context, l *lane, headers map[string]string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.path, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+string(s.o.Token))
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	return l.client.Do(req)
}

// describe asks for the first byte only, to learn the revision's exact size,
// SHA-256 and ETag before any lane starts.
func (s *receiver) describe(ctx context.Context, l *lane) error {
	resp, err := s.get(ctx, l, map[string]string{"Range": "bytes=0-0"})
	if err != nil {
		return s.fail("describe", "connection")
	}
	defer resp.Body.Close()
	var size int64
	switch resp.StatusCode {
	case http.StatusPartialContent:
		var start, end int64
		if n, err := fmt.Sscanf(resp.Header.Get("Content-Range"), "bytes %d-%d/%d", &start, &end, &size); n != 3 || err != nil || start != 0 || end != 0 || size < 1 {
			return s.fail("describe", "invalid_content_range")
		}
	case http.StatusOK:
		// Only an empty file has no first byte: the server then answers the
		// whole (empty) file. A whole non-empty file means ranges are not
		// served, and nothing is read.
		if resp.ContentLength != 0 {
			return s.fail("describe", "ranges_not_served")
		}
	default:
		return s.fail("describe", errorCode(resp))
	}
	etag, digest := resp.Header.Get("ETag"), resp.Header.Get("X-Content-SHA256")
	if !validDigest(digest) || etag == "" || len(etag) > 256 || resp.Header.Get("X-File-Revision-ID") != s.o.FileID {
		return s.fail("describe", "invalid_revision_headers")
	}
	if int64(MaxReceiveSegments)*s.o.SegmentSize < size {
		return s.fail("describe", "too_many_segments")
	}
	s.j = journal{Schema: 1, FileID: s.o.FileID, Size: size, SHA256: digest, ETag: etag, SegmentSize: s.o.SegmentSize, Done: []int64{}}
	s.result.Size, s.result.SHA256 = size, digest
	return nil
}

func validDigest(v string) bool {
	if len(v) != 64 {
		return false
	}
	for _, c := range v {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// prepare creates the partial file and journal, or reopens them on resume
// after checking they describe exactly this revision.
func (s *receiver) prepare() error {
	out := s.o.Out
	if _, err := os.Lstat(out); err == nil {
		return s.fail("prepare", "output_exists")
	} else if !errors.Is(err, fs.ErrNotExist) {
		return s.fail("prepare", "output_unreadable")
	}
	if !s.o.Resume {
		f, err := os.OpenFile(out+PartialSuffix, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
		if errors.Is(err, fs.ErrExist) {
			return s.fail("prepare", "partial_exists_use_resume")
		}
		if err != nil {
			return s.fail("prepare", "partial_not_created")
		}
		s.file = f
		if f.Truncate(s.j.Size) != nil || s.writeJournal() != nil {
			return s.fail("prepare", "partial_not_created")
		}
	} else {
		raw, err := readBounded(out+JournalSuffix, 1<<20)
		if err != nil {
			return s.fail("resume", "journal_unreadable")
		}
		var j journal
		if json.Unmarshal(raw, &j) != nil || j.Schema != 1 || j.FileID != s.j.FileID || j.Size != s.j.Size || j.SHA256 != s.j.SHA256 || j.ETag != s.j.ETag ||
			j.SegmentSize < custody.MinUploadChunk || j.SegmentSize > custody.MaxUploadChunk || j.SegmentSize%custody.MinUploadChunk != 0 || int64(MaxReceiveSegments)*j.SegmentSize < j.Size {
			return s.fail("resume", "partial_describes_other_bytes")
		}
		for _, off := range j.Done {
			if off < 0 || off >= j.Size || off%j.SegmentSize != 0 {
				return s.fail("resume", "partial_describes_other_bytes")
			}
		}
		f, err := os.OpenFile(out+PartialSuffix, os.O_RDWR, 0)
		if err != nil {
			return s.fail("resume", "partial_unreadable")
		}
		s.file = f
		if st, err := f.Stat(); err != nil || !st.Mode().IsRegular() || st.Size() != j.Size {
			return s.fail("resume", "partial_describes_other_bytes")
		}
		s.j = j
		s.result.SegmentSize = j.SegmentSize
	}
	return nil
}

func readBounded(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err == nil && int64(len(data)) > limit {
		err = errors.New("too large")
	}
	return data, err
}

// writeJournal replaces the journal atomically: a crash leaves the old or
// the new list, never a torn one. Segments enter it only after the partial
// file was flushed, so a listed segment is on disk.
func (s *receiver) writeJournal() error {
	data, err := json.Marshal(s.j)
	if err != nil {
		return err
	}
	tmp := s.o.Out + JournalSuffix + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, s.o.Out+JournalSuffix)
	}
	return err
}

func (s *receiver) transfer(ctx context.Context, newT func(dial func(context.Context, string, string) (net.Conn, error)) *http.Transport) error {
	done := map[int64]bool{}
	for _, off := range s.j.Done {
		done[off] = true
	}
	for off := int64(0); off < s.j.Size; off += s.j.SegmentSize {
		s.result.Segments++
		if done[off] {
			s.result.Skipped++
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
	probe := newLaneClient(-2, newT)
	s.lanes = append(s.lanes, probe)
	var wg sync.WaitGroup
	for n := range s.o.MaxLanes {
		l := newLaneClient(n, newT)
		l.buf = make([]byte, s.j.SegmentSize)
		s.lanes = append(s.lanes, l)
		wg.Add(1)
		go func() {
			defer wg.Done()
			s.run(ctx, l)
		}()
	}
	background := make(chan struct{}, 2)
	go func() {
		defer func() { background <- struct{}{} }()
		s.probe(ctx, probe)
	}()
	go func() {
		defer func() { background <- struct{}{} }()
		s.tick(ctx)
	}()
	stop := context.AfterFunc(ctx, func() {
		s.mu.Lock()
		s.cond.Broadcast()
		s.mu.Unlock()
	})
	defer stop()
	wg.Wait()
	cancel()
	<-background
	<-background
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fatal != nil {
		return s.fatal
	}
	if len(s.queue) > 0 || s.inflight > 0 {
		return s.fail("segments", "interrupted")
	}
	return nil
}

func (s *receiver) next(ctx context.Context, l *lane) (int64, bool) {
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
			s.starved = true
		}
		s.cond.Wait()
	}
}

func (s *receiver) done(off int64, retry bool, fatal error) {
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
		// The segment is written; flush it before the journal says so.
		s.j.Done = append(s.j.Done, off)
		if s.file.Sync() != nil || s.writeJournal() != nil {
			s.j.Done = s.j.Done[:len(s.j.Done)-1]
			if s.fatal == nil {
				s.fatal = &refusal{"segments", "partial_not_written"}
				s.result.Stage, s.result.Refusal = "segments", "partial_not_written"
			}
		} else {
			s.result.Received++
		}
	}
	s.cond.Broadcast()
}

func (s *receiver) run(ctx context.Context, l *lane) {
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

// segment reads one range of the pinned revision into the partial file.
// If-Match pins the ETag, which names the revision ID and its SHA-256, so a
// lane can never mix bytes of another revision into this file.
func (s *receiver) segment(ctx context.Context, l *lane, off int64) (retry bool, wait time.Duration, err error) {
	size := custody.SegmentLength(s.j.SegmentSize, s.j.Size, off)
	resp, err := s.get(ctx, l, map[string]string{"Range": fmt.Sprintf("bytes=%d-%d", off, off+size-1), "If-Match": s.j.ETag})
	if err != nil {
		if ctx.Err() != nil {
			return true, 0, nil
		}
		l.client.CloseIdleConnections()
		return true, time.Second, nil
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusPartialContent:
	case resp.StatusCode == http.StatusServiceUnavailable:
		code := errorCode(resp)
		if code == "download_capacity_busy" || code == "download_lanes_busy" || code == "capacity_busy" {
			s.busy.Store(true)
			s.mu.Lock()
			s.result.Busy++
			s.mu.Unlock()
			return true, time.Second, nil
		}
		return true, 2 * time.Second, nil
	case resp.StatusCode == http.StatusPreconditionFailed:
		return false, 0, &refusal{"segments", "revision_changed"}
	case resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests:
		return true, 2 * time.Second, nil
	default:
		return false, 0, &refusal{"segments", errorCode(resp)}
	}
	if resp.Header.Get("Content-Range") != fmt.Sprintf("bytes %d-%d/%d", off, off+size-1, s.j.Size) || resp.ContentLength != size ||
		resp.Header.Get("ETag") != s.j.ETag || resp.Header.Get("X-Content-SHA256") != s.j.SHA256 {
		return false, 0, &refusal{"segments", "range_describes_other_bytes"}
	}
	buf := l.buf[:size]
	if _, err := io.ReadFull(counted{resp.Body, &s.recv}, buf); err != nil {
		if ctx.Err() != nil {
			return true, 0, nil
		}
		// A cut connection: fetch the whole segment again on a fresh one.
		l.client.CloseIdleConnections()
		return true, time.Second, nil
	}
	if _, err := s.file.WriteAt(buf, off); err != nil {
		return false, 0, &refusal{"segments", "partial_not_written"}
	}
	return false, 0, nil
}

// probe measures the path's round trip on its own connection, probesPerTick
// times per tick, with a request the server answers without touching
// storage or PostgreSQL. Its answer queues behind the download's own bytes
// at the bottleneck, so a growing queue shows as a growing probe time.
// A receiving socket gets almost no kernel RTT samples (it sends only
// acknowledgements), so the kernel cannot tell the receiver this.
func (s *receiver) probe(ctx context.Context, l *lane) {
	every := s.o.Tick / probesPerTick
	t := time.NewTicker(every)
	defer t.Stop()
	first := true
	for {
		started := time.Now()
		s.probeStarted.Store(started.UnixNano())
		pctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		req, err := http.NewRequestWithContext(pctx, http.MethodGet, strings.TrimSuffix(s.o.Base, "/")+"/healthz", nil)
		if err == nil {
			var resp *http.Response
			if resp, err = l.client.Do(req); err == nil {
				_, err = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
				resp.Body.Close()
				if resp.StatusCode != http.StatusOK {
					err = errors.New(resp.Status)
				}
			}
		}
		cancel()
		elapsed := time.Since(started)
		s.probeStarted.Store(0)
		// The first answer includes the TCP and TLS handshakes.
		if err == nil && !first {
			s.probeMu.Lock()
			if s.probes = append(s.probes, elapsed); len(s.probes) > probesPerTick {
				s.probes = s.probes[1:]
			}
			s.probeMu.Unlock()
		} else if err != nil {
			l.client.CloseIdleConnections()
		}
		first = first && err != nil
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// probeRTT is the median of the last probesPerTick answers, so one lost
// probe packet (a retransmission) does not read as a queue. A probe still
// unanswered after a whole tick counts as at least its wait so far: the
// path is then too congested for any answer to arrive.
func (s *receiver) probeRTT(now time.Time) time.Duration {
	s.probeMu.Lock()
	recent := slices.Clone(s.probes)
	s.probeMu.Unlock()
	var rtt time.Duration
	if len(recent) > 0 {
		slices.Sort(recent)
		rtt = recent[len(recent)/2]
	}
	if started := s.probeStarted.Load(); started != 0 && rtt > 0 {
		if waited := now.Sub(time.Unix(0, started)); waited > s.o.Tick {
			rtt = max(rtt, waited)
		}
	}
	return rtt
}

func (s *receiver) tick(ctx context.Context) {
	t := time.NewTicker(s.o.Tick)
	defer t.Stop()
	start, last := time.Now(), time.Now()
	var lastRecv int64
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			s.mu.Lock()
			starved := s.starved
			s.starved = false
			s.mu.Unlock()
			// Bytes read from the lanes' sockets have crossed the path:
			// unlike a sender, a receiver needs no kernel queue correction.
			recv := s.recv.Load()
			rate := float64(max(0, recv-lastRecv)) / now.Sub(last).Seconds()
			lastRecv, last = recv, now
			rtt := s.probeRTT(now)
			s.ctrl.Draining = starved
			decision := s.ctrl.Step(rate, rtt, 0, s.busy.Swap(false))
			s.mu.Lock()
			s.active = s.ctrl.Lanes()
			held := int64(len(s.j.Done)) * s.j.SegmentSize
			sample := Sample{AtMillis: now.Sub(start).Milliseconds(), Lanes: s.active, Goodput: rate * 8, RTTMillis: millis(rtt), BaseMillis: millis(s.ctrl.Base()), QueueMillis: millis(s.ctrl.Queue()), Decision: decision, Held: min(held, s.j.Size)}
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

// finish hashes the whole partial file and only then links it to Out. A
// mismatch cannot be blamed on one segment, so the partial and journal are
// removed and nothing appears at Out.
func (s *receiver) finish() error {
	if s.file.Sync() != nil {
		return s.fail("verify", "partial_not_written")
	}
	if _, err := s.file.Seek(0, io.SeekStart); err != nil {
		return s.fail("verify", "partial_unreadable")
	}
	h := secure.NewDigest()
	n, err := io.Copy(h, s.file)
	if err != nil {
		return s.fail("verify", "partial_unreadable")
	}
	partial, j := s.o.Out+PartialSuffix, s.o.Out+JournalSuffix
	if n != s.j.Size || fmt.Sprintf("%x", h.Sum(nil)) != s.j.SHA256 {
		os.Remove(partial)
		os.Remove(j)
		return s.fail("verify", "sha256_mismatch")
	}
	// A hard link appears atomically and never replaces an existing file.
	if err := os.Link(partial, s.o.Out); err != nil {
		if errors.Is(err, fs.ErrExist) {
			return s.fail("verify", "output_exists")
		}
		return s.fail("verify", "output_not_created")
	}
	os.Remove(partial)
	os.Remove(j)
	if d, err := os.Open(filepath.Dir(s.o.Out)); err == nil {
		_ = durablefs.SyncDirectory(d)
		d.Close()
	}
	s.result.Result, s.result.Stage, s.result.Refusal = "verified", "", ""
	return nil
}

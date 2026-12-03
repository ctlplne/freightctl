// Package metrics keeps bounded, tenant-free process counters and writes them
// in the Prometheus text exposition format (version 0.0.4).
//
// ELI5: it is a tally sheet on the server's wall. It counts how many requests
// each kind of door (route pattern) handled and how long they took, but it
// never writes down who knocked or what they carried. Tenant, partner, file
// and account IDs never become labels; route labels are the registered
// patterns such as /v1/tenants/{tenant}/..., so the number of rows is fixed
// by the code, not by traffic.
package metrics

import (
	"bufio"
	"fmt"
	"io"
	"math"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// MaxSeries bounds distinct request label sets; later sets are counted as
// dropped instead of growing memory without limit.
const MaxSeries = 4096

// Buckets are request-duration upper bounds in seconds.
var Buckets = []float64{0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30, 90}

var methods = map[string]bool{"GET": true, "HEAD": true, "POST": true, "PUT": true, "PATCH": true, "DELETE": true, "OPTIONS": true,
	"PROPFIND": true, "PROPPATCH": true, "MKCOL": true, "COPY": true, "MOVE": true, "LOCK": true, "UNLOCK": true}

type key struct{ route, method, class string }

type histogram struct {
	counts []uint64
	sum    float64
	total  uint64
}

type Registry struct {
	mu        sync.Mutex
	requests  map[key]uint64
	durations map[string]*histogram
	rejected  map[string]uint64
	dropped   uint64
	started   time.Time
}

func New() *Registry {
	return &Registry{requests: map[key]uint64{}, durations: map[string]*histogram{}, rejected: map[string]uint64{}, started: time.Now()}
}

// Method maps any request method onto a fixed vocabulary.
func Method(m string) string {
	if methods[m] {
		return m
	}
	return "OTHER"
}

// Route keeps only the path of a registered pattern; an empty pattern means
// no route matched.
func Route(pattern string) string {
	if pattern == "" {
		return "unmatched"
	}
	if i := strings.IndexByte(pattern, ' '); i >= 0 {
		pattern = pattern[i+1:]
	}
	return pattern
}

func class(code int) string {
	if code < 100 || code > 599 {
		return "other"
	}
	return strconv.Itoa(code/100) + "xx"
}

// Observe records one completed request.
func (r *Registry) Observe(pattern, method string, code int, elapsed time.Duration) {
	k := key{Route(pattern), Method(method), class(code)}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.requests[k]; !ok && len(r.requests) >= MaxSeries {
		r.dropped++
		return
	}
	r.requests[k]++
	h := r.durations[k.route]
	if h == nil {
		h = &histogram{counts: make([]uint64, len(Buckets))}
		r.durations[k.route] = h
	}
	seconds := elapsed.Seconds()
	for i, bound := range Buckets {
		if seconds <= bound {
			h.counts[i]++
		}
	}
	h.sum += seconds
	h.total++
}

// Reject records a request refused before routing, for a fixed reason code.
func (r *Registry) Reject(reason string) {
	r.mu.Lock()
	r.rejected[reason]++
	r.mu.Unlock()
}

// Gauge is a point-in-time value supplied by the caller at scrape time.
type Gauge struct {
	Name, Help string
	Labels     [][2]string
	Value      float64
	Counter    bool
}

func escape(v string) string {
	return strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`).Replace(v)
}

func labels(pairs ...[2]string) string {
	if len(pairs) == 0 {
		return ""
	}
	parts := make([]string, len(pairs))
	for i, p := range pairs {
		parts[i] = p[0] + `="` + escape(p[1]) + `"`
	}
	return "{" + strings.Join(parts, ",") + "}"
}

func number(v float64) string {
	switch {
	case math.IsInf(v, 1):
		return "+Inf"
	case math.IsInf(v, -1):
		return "-Inf"
	case math.IsNaN(v):
		return "NaN"
	}
	// Whole numbers below 2^53 print exactly, without an exponent, so byte
	// counts read and grep as written.
	if v == math.Trunc(v) && math.Abs(v) < 1<<53 {
		return strconv.FormatFloat(v, 'f', -1, 64)
	}
	return strconv.FormatFloat(v, 'g', -1, 64)
}

// Write emits counters, histograms and the supplied gauges in a stable order.
func (r *Registry) Write(out io.Writer, gauges []Gauge) error {
	r.mu.Lock()
	keys := make([]key, 0, len(r.requests))
	for k := range r.requests {
		keys = append(keys, k)
	}
	requests := make(map[key]uint64, len(r.requests))
	for k, v := range r.requests {
		requests[k] = v
	}
	routes := make([]string, 0, len(r.durations))
	durations := make(map[string]histogram, len(r.durations))
	for route, h := range r.durations {
		routes = append(routes, route)
		durations[route] = histogram{counts: append([]uint64(nil), h.counts...), sum: h.sum, total: h.total}
	}
	reasons := make([]string, 0, len(r.rejected))
	rejected := make(map[string]uint64, len(r.rejected))
	for reason, v := range r.rejected {
		reasons = append(reasons, reason)
		rejected[reason] = v
	}
	dropped, started := r.dropped, r.started
	r.mu.Unlock()
	sort.Slice(keys, func(i, j int) bool {
		a, b := keys[i], keys[j]
		if a.route != b.route {
			return a.route < b.route
		}
		if a.method != b.method {
			return a.method < b.method
		}
		return a.class < b.class
	})
	sort.Strings(routes)
	sort.Strings(reasons)
	w := bufio.NewWriter(out)
	fmt.Fprintln(w, "# HELP freightctl_http_requests_total Completed HTTPS requests by registered route pattern, method and status class. Labels never carry tenant, partner, account or file IDs.")
	fmt.Fprintln(w, "# TYPE freightctl_http_requests_total counter")
	for _, k := range keys {
		fmt.Fprintf(w, "freightctl_http_requests_total%s %d\n", labels([2]string{"route", k.route}, [2]string{"method", k.method}, [2]string{"code", k.class}), requests[k])
	}
	fmt.Fprintln(w, "# HELP freightctl_http_request_duration_seconds Time from admission to handler return, by registered route pattern.")
	fmt.Fprintln(w, "# TYPE freightctl_http_request_duration_seconds histogram")
	for _, route := range routes {
		h := durations[route]
		for i, bound := range Buckets {
			fmt.Fprintf(w, "freightctl_http_request_duration_seconds_bucket%s %d\n", labels([2]string{"route", route}, [2]string{"le", number(bound)}), h.counts[i])
		}
		fmt.Fprintf(w, "freightctl_http_request_duration_seconds_bucket%s %d\n", labels([2]string{"route", route}, [2]string{"le", "+Inf"}), h.total)
		fmt.Fprintf(w, "freightctl_http_request_duration_seconds_sum%s %s\n", labels([2]string{"route", route}), number(h.sum))
		fmt.Fprintf(w, "freightctl_http_request_duration_seconds_count%s %d\n", labels([2]string{"route", route}), h.total)
	}
	fmt.Fprintln(w, "# HELP freightctl_http_rejected_total Requests refused before routing, by fixed reason code.")
	fmt.Fprintln(w, "# TYPE freightctl_http_rejected_total counter")
	for _, reason := range reasons {
		fmt.Fprintf(w, "freightctl_http_rejected_total%s %d\n", labels([2]string{"reason", reason}), rejected[reason])
	}
	fmt.Fprintln(w, "# HELP freightctl_metrics_series_dropped_total Request observations not recorded because the label-set bound was reached.")
	fmt.Fprintln(w, "# TYPE freightctl_metrics_series_dropped_total counter")
	fmt.Fprintf(w, "freightctl_metrics_series_dropped_total %d\n", dropped)
	fmt.Fprintln(w, "# HELP freightctl_process_start_time_seconds Unix time this metrics registry started.")
	fmt.Fprintln(w, "# TYPE freightctl_process_start_time_seconds gauge")
	fmt.Fprintf(w, "freightctl_process_start_time_seconds %s\n", number(float64(started.UnixNano())/1e9))
	writeGauges(w, gauges)
	return w.Flush()
}

// WriteGauges writes only the given gauges in the same exposition format.
// Gauges sharing a name must be adjacent so each family has one TYPE line.
func WriteGauges(out io.Writer, gauges []Gauge) error {
	w := bufio.NewWriter(out)
	writeGauges(w, gauges)
	return w.Flush()
}

func writeGauges(w *bufio.Writer, gauges []Gauge) {
	seen := map[string]bool{}
	for _, g := range gauges {
		if !seen[g.Name] {
			seen[g.Name] = true
			kind := "gauge"
			if g.Counter {
				kind = "counter"
			}
			fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s %s\n", g.Name, g.Help, g.Name, kind)
		}
		fmt.Fprintf(w, "%s%s %s\n", g.Name, labels(g.Labels...), number(g.Value))
	}
}

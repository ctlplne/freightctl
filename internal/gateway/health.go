package gateway

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
)

// edgeStats counts what the edge's own health view reports: sessions that
// ended by route and outcome, and sessions refused by route and reason.
// Route names, outcomes and reasons are closed vocabularies, so they are
// safe as labels; client addresses and payload never are counted.
type edgeStats struct {
	mu      sync.Mutex
	ended   map[[2]string]int64
	refused map[[2]string]int64
}

// count adds one ended session (refused false) or refusal (refused true).
// Both maps are only touched under the mutex.
func (s *edgeStats) count(refused bool, route, label string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m := &s.ended
	if refused {
		m = &s.refused
	}
	if *m == nil {
		*m = map[[2]string]int64{}
	}
	(*m)[[2]string{route, label}]++
}

func (s *edgeStats) snapshot(refused bool) [][3]string {
	s.mu.Lock()
	defer s.mu.Unlock()
	m := s.ended
	if refused {
		m = s.refused
	}
	out := make([][3]string, 0, len(m))
	for k, v := range m {
		out = append(out, [3]string{k[0], k[1], fmt.Sprint(v)})
	}
	slices.SortFunc(out, func(a, b [3]string) int { return strings.Compare(a[0]+"\x00"+a[1], b[0]+"\x00"+b[1]) })
	return out
}

// serveHealth answers the edge's own health on its loopback address, like
// a gauge panel inside the guard hut rather than on the outer wall:
// /readyz says whether a partner connecting now would be carried (the
// listeners are bound and at least one link is waiting), and /metrics
// gives Prometheus the counts behind it. Nothing else is served.
func (e *Edge) serveHealth(ctx context.Context, l net.Listener) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, _ *http.Request) {
		idle := e.IdleLinks()
		body := map[string]any{"ready": idle > 0, "idle_links": idle, "active_sessions": len(e.sessions)}
		status := http.StatusOK
		if idle == 0 {
			body["reason"], status = "no_link", http.StatusServiceUnavailable
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(status)
		json.NewEncoder(w).Encode(body)
	})
	mux.HandleFunc("GET /metrics", func(w http.ResponseWriter, _ *http.Request) {
		// The ended sessions are read before the crossing ones: a session
		// leaves the second count before it enters the first, so read in this
		// order no session is ever in both.
		ended := e.stats.snapshot(false)
		var b strings.Builder
		fmt.Fprintf(&b, "# HELP freightctl_gateway_idle_links Authenticated link connections waiting at the edge.\n# TYPE freightctl_gateway_idle_links gauge\nfreightctl_gateway_idle_links %d\n", e.IdleLinks())
		b.WriteString("# HELP freightctl_gateway_active_sessions Client sessions crossing the edge now, by route.\n# TYPE freightctl_gateway_active_sessions gauge\n")
		for _, r := range e.clients {
			fmt.Fprintf(&b, "freightctl_gateway_active_sessions{route=%q} %d\n", r.Name, len(e.routes[r.Name]))
		}
		b.WriteString("# HELP freightctl_gateway_sessions_total Client sessions that ended, by route and outcome.\n# TYPE freightctl_gateway_sessions_total counter\n")
		for _, x := range ended {
			fmt.Fprintf(&b, "freightctl_gateway_sessions_total{route=%q,outcome=%q} %s\n", x[0], x[1], x[2])
		}
		b.WriteString("# HELP freightctl_gateway_refusals_total Client sessions refused, by route and reason.\n# TYPE freightctl_gateway_refusals_total counter\n")
		for _, x := range e.stats.snapshot(true) {
			fmt.Fprintf(&b, "freightctl_gateway_refusals_total{route=%q,reason=%q} %s\n", x[0], x[1], x[2])
		}
		w.Header().Set("Content-Type", "text/plain; version=0.0.4")
		w.Header().Set("Cache-Control", "no-store")
		w.Write([]byte(b.String()))
	})
	server := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second, MaxHeaderBytes: 8 << 10}
	stop := context.AfterFunc(ctx, func() { server.Close() })
	defer stop()
	server.Serve(l)
}

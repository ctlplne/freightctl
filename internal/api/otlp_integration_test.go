//go:build integration

package api

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/audit"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/otlp"
)

func TestRequestSpansReachTheCollectorWithoutTenantIdentifiers(t *testing.T) {
	service, scope, admin, _ := browserAPI(t, time.Minute)
	var mu sync.Mutex
	var bodies []string
	collector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		mu.Lock()
		bodies = append(bodies, string(raw))
		mu.Unlock()
	}))
	defer collector.Close()
	exporter, err := otlp.New(collector.URL+"/v1/traces", "freightctl", collector.Client())
	if err != nil {
		t.Fatal(err)
	}
	token := strings.Repeat("7e", 32)
	server := httptest.NewTLSServer(NewWithOptions(service, &audit.Service{DB: service.DB}, Options{BrowserSessionLifetime: time.Minute, MetricsTokenDigest: secure.Digest([]byte(token)), Spans: exporter}))
	defer server.Close()
	do := func(path, bearer, traceparent string) {
		t.Helper()
		r, _ := http.NewRequest("GET", server.URL+path, nil)
		if bearer != "" {
			r.Header.Set("Authorization", "Bearer "+bearer)
		}
		if traceparent != "" {
			r.Header.Set("traceparent", traceparent)
		}
		resp, err := server.Client().Do(r)
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}
	do("/healthz", "", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
	do("/v1/tenants/"+scope.Tenant+"/partners/"+scope.Partner+"/attention?horizon_seconds=3600", string(admin.Bytes), "")
	do("/metrics", token, "")
	exporter.Close()
	mu.Lock()
	all := strings.Join(bodies, "\n")
	mu.Unlock()
	var spans []map[string]any
	for _, body := range bodies {
		var req struct {
			ResourceSpans []struct {
				ScopeSpans []struct{ Spans []map[string]any }
			}
		}
		if json.Unmarshal([]byte(body), &req) != nil {
			t.Fatalf("collector got non-OTLP JSON: %s", body)
		}
		for _, rs := range req.ResourceSpans {
			for _, ss := range rs.ScopeSpans {
				spans = append(spans, ss.Spans...)
			}
		}
	}
	if len(spans) != 2 {
		t.Fatalf("want two request spans (scrapes excluded), got %d: %s", len(spans), all)
	}
	if spans[0]["traceId"] != "4bf92f3577b34da6a3ce929d0e0e4736" || spans[0]["parentSpanId"] != "00f067aa0ba902b7" || spans[0]["name"] != "GET /healthz" {
		t.Fatalf("caller trace not continued: %+v", spans[0])
	}
	if spans[1]["name"] != "GET /v1/tenants/{tenant}/partners/{partner}/attention" || spans[1]["parentSpanId"] != nil {
		t.Fatalf("attention span: %+v", spans[1])
	}
	for _, private := range []string{scope.Tenant, scope.Partner, string(admin.Bytes), token, "horizon_seconds"} {
		if strings.Contains(all, private) {
			t.Fatalf("span export exposed %q", private)
		}
	}
	if exporter.Exported.Load() != 2 || exporter.Dropped.Load() != 0 || exporter.Failed.Load() != 0 {
		t.Fatalf("counters: %d %d %d", exporter.Exported.Load(), exporter.Dropped.Load(), exporter.Failed.Load())
	}
}

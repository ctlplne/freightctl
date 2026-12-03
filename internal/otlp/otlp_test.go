package otlp

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestEncodeFollowsOTLPJSONMapping(t *testing.T) {
	start := time.Unix(1700000000, 123)
	raw, err := Encode("freightctl", []Span{{TraceID: strings.Repeat("ab", 16), SpanID: strings.Repeat("cd", 8), ParentID: strings.Repeat("ef", 8), Route: "/v1/tenants/{tenant}/x", Method: "GET", Status: 503, Start: start, End: start.Add(time.Millisecond)}})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"traceId":"abababababababababababababababab"`, `"parentSpanId":"efefefefefefefef"`, `"kind":2`,
		`"startTimeUnixNano":"1700000000000000123"`, `"endTimeUnixNano":"1700000000001000123"`, `"intValue":"503"`, `"code":2`,
		`"key":"service.name","value":{"stringValue":"freightctl"}`, `"name":"GET /v1/tenants/{tenant}/x"`} {
		if !strings.Contains(string(raw), want) {
			t.Fatalf("missing %s in %s", want, raw)
		}
	}
	var decoded map[string]any
	if json.Unmarshal(raw, &decoded) != nil {
		t.Fatal("not JSON")
	}
}

func TestEndpointMustNotSendClearTextOffHost(t *testing.T) {
	for _, ok := range []string{"https://collector.example:4318/v1/traces", "http://127.0.0.1:4318/v1/traces", "http://[::1]:4318/v1/traces"} {
		if ValidateEndpoint(ok) != nil {
			t.Fatalf("refused %s", ok)
		}
	}
	for _, bad := range []string{"http://collector.example:4318/v1/traces", "http://localhost:4318/v1/traces", "https://user:pw@c.example/v1/traces", "https://c.example/v1/traces?x=1", "ftp://c.example/", "/v1/traces"} {
		if ValidateEndpoint(bad) == nil {
			t.Fatalf("accepted %s", bad)
		}
	}
}

func TestExporterBatchesFlushesOnCloseAndCountsFailures(t *testing.T) {
	var mu sync.Mutex
	spans, fail := 0, false
	collector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var req struct {
			ResourceSpans []struct {
				ScopeSpans []struct{ Spans []json.RawMessage }
			}
		}
		if r.Method != "POST" || r.Header.Get("Content-Type") != "application/json" || json.Unmarshal(raw, &req) != nil {
			w.WriteHeader(400)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		if fail {
			w.WriteHeader(503)
			return
		}
		spans += len(req.ResourceSpans[0].ScopeSpans[0].Spans)
	}))
	defer collector.Close()
	e, err := New(collector.URL+"/v1/traces", "freightctl", collector.Client())
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 300; i++ {
		e.Offer(Span{TraceID: strings.Repeat("1", 32), SpanID: strings.Repeat("2", 16), Route: "/healthz", Method: "GET", Status: 200, Start: time.Now(), End: time.Now()})
	}
	e.Close()
	mu.Lock()
	got := spans
	fail = true
	mu.Unlock()
	if got != 300 || e.Exported.Load() != 300 || e.Dropped.Load() != 0 {
		t.Fatalf("exported %d (counter %d, dropped %d)", got, e.Exported.Load(), e.Dropped.Load())
	}
	f, _ := New(collector.URL+"/v1/traces", "freightctl", collector.Client())
	f.Offer(Span{TraceID: strings.Repeat("1", 32), SpanID: strings.Repeat("2", 16), Route: "/healthz", Method: "GET", Status: 200})
	f.Close()
	if f.Failed.Load() != 1 || f.Exported.Load() != 0 {
		t.Fatalf("refused batch not counted as failed: %d", f.Failed.Load())
	}
}

func TestFullQueueDropsInsteadOfBlocking(t *testing.T) {
	block := make(chan struct{})
	collector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { <-block }))
	defer collector.Close()
	defer close(block)
	e, _ := New(collector.URL+"/v1/traces", "freightctl", collector.Client())
	started := time.Now()
	for i := 0; i < QueueSize+BatchSize+500; i++ {
		e.Offer(Span{Route: "/healthz"})
	}
	if time.Since(started) > time.Second || e.Dropped.Load() == 0 {
		t.Fatalf("offer blocked or nothing dropped: %s, dropped %d", time.Since(started), e.Dropped.Load())
	}
}

// An outbound CLIENT span has a fixed name, no attributes and an error
// status when it failed, so nothing about the destination leaves in it.
func TestEncodeClientSpanCarriesNoDestination(t *testing.T) {
	start := time.Unix(1700000000, 0)
	raw, err := Encode("freightctl", []Span{{TraceID: strings.Repeat("ab", 16), SpanID: strings.Repeat("cd", 8), ParentID: strings.Repeat("ef", 8), Kind: KindClient, Name: "freightctl delivery attempt", Failed: true, Start: start, End: start.Add(time.Second)}})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"kind":3`, `"name":"freightctl delivery attempt"`, `"attributes":[]`, `"code":2`, `"parentSpanId":"efefefefefefefef"`} {
		if !strings.Contains(string(raw), want) {
			t.Fatalf("missing %s in %s", want, raw)
		}
	}
	if strings.Contains(string(raw), "http.") {
		t.Fatalf("client span carries HTTP attributes: %s", raw)
	}
}

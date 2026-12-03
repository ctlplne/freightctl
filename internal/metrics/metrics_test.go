package metrics

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

func TestExpositionIsTenantFreeBoundedAndStable(t *testing.T) {
	r := New()
	r.Observe("GET /v1/tenants/{tenant}/partners/{partner}/attention", "GET", 200, 30*time.Millisecond)
	r.Observe("GET /v1/tenants/{tenant}/partners/{partner}/attention", "GET", 403, 2*time.Second)
	r.Observe("", "BREW\"\n", 404, time.Millisecond)
	r.Reject("capacity_busy")
	var a, b bytes.Buffer
	if err := r.Write(&a, []Gauge{{Name: "freightctl_http_in_flight", Help: "x", Value: 1}}); err != nil {
		t.Fatal(err)
	}
	if err := r.Write(&b, []Gauge{{Name: "freightctl_http_in_flight", Help: "x", Value: 1}}); err != nil || a.String() != b.String() {
		t.Fatal("exposition not stable")
	}
	out := a.String()
	for _, want := range []string{
		`freightctl_http_requests_total{route="/v1/tenants/{tenant}/partners/{partner}/attention",method="GET",code="2xx"} 1`,
		`freightctl_http_requests_total{route="/v1/tenants/{tenant}/partners/{partner}/attention",method="GET",code="4xx"} 1`,
		`freightctl_http_requests_total{route="unmatched",method="OTHER",code="4xx"} 1`,
		`freightctl_http_request_duration_seconds_bucket{route="/v1/tenants/{tenant}/partners/{partner}/attention",le="0.05"} 1`,
		`freightctl_http_request_duration_seconds_bucket{route="/v1/tenants/{tenant}/partners/{partner}/attention",le="2.5"} 2`,
		`freightctl_http_request_duration_seconds_bucket{route="/v1/tenants/{tenant}/partners/{partner}/attention",le="+Inf"} 2`,
		`freightctl_http_request_duration_seconds_count{route="/v1/tenants/{tenant}/partners/{partner}/attention"} 2`,
		`freightctl_http_rejected_total{reason="capacity_busy"} 1`,
		"freightctl_metrics_series_dropped_total 0",
		"# TYPE freightctl_http_in_flight gauge\nfreightctl_http_in_flight 1",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "BREW") {
		t.Fatal("arbitrary method became a label")
	}
}

func TestSeriesBoundCountsDropsInsteadOfGrowing(t *testing.T) {
	r := New()
	for i := 0; i < MaxSeries+10; i++ {
		r.Observe("GET /p"+string(rune('a'+i%26))+strings.Repeat("x", i/26), "GET", 200, time.Millisecond)
	}
	if len(r.requests) != MaxSeries || r.dropped != 10 {
		t.Fatalf("series %d dropped %d", len(r.requests), r.dropped)
	}
	var out bytes.Buffer
	if err := r.Write(&out, nil); err != nil || !strings.Contains(out.String(), "freightctl_metrics_series_dropped_total 10") {
		t.Fatal("dropped count not exposed")
	}
}

func TestWholeNumbersPrintWithoutExponent(t *testing.T) {
	for v, want := range map[float64]string{67108864: "67108864", 0: "0", -3: "-3", 0.005: "0.005", 1.5e300: "1.5e+300"} {
		if got := number(v); got != want {
			t.Fatalf("%v printed %q, want %q", v, got, want)
		}
	}
}

func TestLabelValuesAreEscaped(t *testing.T) {
	if got := labels([2]string{"route", "a\"b\\c\nd"}); got != `{route="a\"b\\c\nd"}` {
		t.Fatal(got)
	}
}

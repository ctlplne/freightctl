//go:build integration

package api

import (
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/audit"
	secure "github.com/ctlplne/freightctl/internal/crypto"
)

// One exposition line: comment, or name{labels} value.
var expositionLine = regexp.MustCompile(`^(# (HELP|TYPE) [a-z_][a-z0-9_]* .+|[a-z_][a-z0-9_]*(\{[a-z_]+="([^"\\\n]|\\.)*"(,[a-z_]+="([^"\\\n]|\\.)*")*\})? (-?[0-9.e+-]+|\+Inf|-Inf|NaN))$`)

func TestMetricsRequireScrapeTokenAndNeverCarryTenantIdentifiers(t *testing.T) {
	service, scope, admin, _ := browserAPI(t, time.Minute)
	token := strings.Repeat("a1", 32)
	disabled := httptest.NewTLSServer(New(service, &audit.Service{DB: service.DB}))
	t.Cleanup(disabled.Close)
	if resp, err := disabled.Client().Get(disabled.URL + "/metrics"); err != nil || resp.StatusCode != 404 {
		t.Fatalf("metrics enabled without a token: %v %v", resp, err)
	}
	server := httptest.NewTLSServer(NewWithOptions(service, &audit.Service{DB: service.DB}, Options{BrowserSessionLifetime: time.Minute, MetricsTokenDigest: secure.Digest([]byte(token))}))
	t.Cleanup(server.Close)
	client := server.Client()
	client.Timeout = 10 * time.Second
	get := func(path, bearer string, want int) string {
		t.Helper()
		r, _ := http.NewRequest("GET", server.URL+path, nil)
		if bearer != "" {
			r.Header.Set("Authorization", "Bearer "+bearer)
		}
		resp, err := client.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		if resp.StatusCode != want {
			t.Fatalf("%s: %d %s", path, resp.StatusCode, raw)
		}
		return string(raw)
	}
	get("/metrics", "", 401)
	get("/metrics", strings.Repeat("b2", 32), 401)
	if resp, err := client.Post(server.URL+"/metrics", "text/plain", nil); err != nil || resp.StatusCode != 405 {
		t.Fatalf("metrics accepted POST: %v %v", resp, err)
	}
	get("/healthz", "", 200)
	get("/readyz", "", 200)
	attention := "/v1/tenants/" + scope.Tenant + "/partners/" + scope.Partner + "/attention?horizon_seconds=3600"
	get(attention, string(admin.Bytes), 200)
	get(attention, strings.Repeat("c3", 32), 401)
	get("/v1/tenants/"+scope.Tenant+"/no-such-route", "", 404)

	out := get("/metrics", token, 200)
	for _, want := range []string{
		`freightctl_http_requests_total{route="/healthz",method="GET",code="2xx"} 1`,
		`freightctl_http_requests_total{route="/v1/tenants/{tenant}/partners/{partner}/attention",method="GET",code="2xx"} 1`,
		`freightctl_http_requests_total{route="/v1/tenants/{tenant}/partners/{partner}/attention",method="GET",code="4xx"} 1`,
		`freightctl_http_requests_total{route="unmatched",method="GET",code="4xx"} 1`,
		`freightctl_http_request_duration_seconds_count{route="/readyz"} 1`,
		`freightctl_http_rejected_total{reason="metrics_unauthorized"} 2`,
		"freightctl_readiness_last_probe 1",
		"freightctl_http_capacity 8",
		"# TYPE freightctl_db_pool_waited_acquires_total counter",
		"# TYPE go_goroutines gauge",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in:\n%s", want, out)
		}
	}
	// No IDs, secrets or request paths with real values ever become labels.
	for _, private := range []string{scope.Tenant, scope.Partner, string(admin.Bytes), token, "no-such-route", "horizon_seconds"} {
		if strings.Contains(out, private) {
			t.Fatalf("metrics exposed %q", private)
		}
	}
	if strings.Contains(out, `route="/metrics"`) {
		t.Fatal("scrapes counted as application traffic")
	}
	for i, line := range strings.Split(strings.TrimSuffix(out, "\n"), "\n") {
		if !expositionLine.MatchString(line) {
			t.Fatalf("line %d is not Prometheus text format: %q", i+1, line)
		}
	}
}

//go:build integration

package api

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/audit"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/otlp"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/jackc/pgx/v5"
)

// One exposition line: comment, or name{labels} value.
var expositionLine = regexp.MustCompile(`^(# (HELP|TYPE) [a-z_][a-z0-9_]* .+|[a-z_][a-z0-9_]*(\{[a-z_]+="([^"\\\n]|\\.)*"(,[a-z_]+="([^"\\\n]|\\.)*")*\})? (-?[0-9.e+-]+|\+Inf|-Inf|NaN))$`)

func TestMetricsRequireScrapeTokenAndNeverCarryTenantIdentifiers(t *testing.T) {
	service, scope, admin, _, refs := browserAPIWithReferences(t, time.Minute)
	token := strings.Repeat("a1", 32)
	disabled := httptest.NewTLSServer(New(service, &audit.Service{DB: service.DB}))
	t.Cleanup(disabled.Close)
	if resp, err := disabled.Client().Get(disabled.URL + "/metrics"); err != nil || resp.StatusCode != 404 {
		t.Fatalf("metrics enabled without a token: %v %v", resp, err)
	}
	logs := &lockedBuffer{}
	collector := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	t.Cleanup(collector.Close)
	spans, err := otlp.New(collector.URL+"/v1/traces", "freightctl", collector.Client())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(spans.Close)
	server := httptest.NewTLSServer(NewWithOptions(service, &audit.Service{DB: service.DB}, Options{BrowserSessionLifetime: time.Minute, MetricsTokenDigest: secure.Digest([]byte(token)), CertificateNotAfter: func() time.Time { return time.Unix(1893456000, 0) }, Logger: slog.New(slog.NewJSONHandler(logs, nil)), Spans: spans}))
	t.Cleanup(server.Close)
	client := server.Client()
	client.Timeout = 10 * time.Second
	ids := map[string]string{}
	traceparent := ""
	get := func(path, bearer string, want int) string {
		t.Helper()
		r, _ := http.NewRequest("GET", server.URL+path, nil)
		if traceparent != "" {
			r.Header.Set("traceparent", traceparent)
		}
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
		if id := resp.Header.Get("X-Request-Id"); path != "/metrics" {
			if !secureID(id) {
				t.Fatalf("%s returned no request ID", path)
			}
			ids[id] = path
		}
		return string(raw)
	}
	get("/metrics", "", 401)
	get("/metrics", strings.Repeat("b2", 32), 401)
	if resp, err := client.Post(server.URL+"/metrics", "text/plain", nil); err != nil || resp.StatusCode != 405 {
		t.Fatalf("metrics accepted POST: %v %v", resp, err)
	}
	traceparent = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
	get("/healthz", "", 200)
	traceparent = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01\"injected"
	get("/readyz", "", 200)
	traceparent = ""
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
		`freightctl_dependency_up{dependency="postgresql"} 1`,
		`freightctl_dependency_up{dependency="custody_storage"} 1`,
		"freightctl_custody_quota_bytes " + strconv.FormatInt(service.MaxStored, 10),
		"freightctl_custody_object_limit 10000",
		"freightctl_custody_stored_bytes ",
		"freightctl_custody_largest_tenant_bytes ",
		"freightctl_custody_tenant_limit_bytes " + strconv.FormatInt(service.MaxStored, 10),
		"freightctl_custody_largest_tenant_objects ",
		"freightctl_custody_tenant_limit_objects 1000000",
		"freightctl_custody_fullest_tenant_ratio 0",
		"freightctl_custody_objects ",
		"freightctl_custody_filesystem_free_bytes ",
		"freightctl_custody_filesystem_size_bytes ",
		"freightctl_tls_certificate_expiry_timestamp_seconds 1893456000",
		"freightctl_restore_acknowledged 1",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in:\n%s", want, out)
		}
	}
	// This server and PostgreSQL share one host clock here, so the offset
	// is well inside a second, and within its own uncertainty plus the
	// database's clock resolution of the true offset of zero.
	gauge := func(name string) float64 {
		t.Helper()
		for _, l := range strings.Split(out, "\n") {
			if v, ok := strings.CutPrefix(l, name+" "); ok {
				f, err := strconv.ParseFloat(v, 64)
				if err != nil {
					t.Fatal(name, v)
				}
				return f
			}
		}
		t.Fatalf("missing %s in:\n%s", name, out)
		return 0
	}
	offset, uncertainty := gauge("freightctl_database_clock_offset_seconds"), gauge("freightctl_database_clock_offset_uncertainty_seconds")
	if offset < -1 || offset > 1 || uncertainty < 0 || uncertainty > 1 {
		t.Fatalf("clock offset %v ± %v on one host", offset, uncertainty)
	}
	t.Logf("this server's clock minus PostgreSQL's: %.6f s ± %.6f s", offset, uncertainty)
	// No IDs, secrets or request paths with real values ever become labels.
	for _, private := range []string{scope.Tenant, scope.Partner, string(admin.Bytes), token, "no-such-route", "horizon_seconds"} {
		if strings.Contains(out, private) {
			t.Fatalf("metrics exposed %q", private)
		}
	}
	type line struct {
		Level, Msg, Route, Method, Reason string
		RequestID                         string  `json:"request_id"`
		Status                            int     `json:"status"`
		Duration                          float64 `json:"duration_ms"`
		TraceID                           string  `json:"trace_id"`
		SpanID                            string  `json:"span_id"`
		ParentSpanID                      string  `json:"parent_span_id"`
	}
	raw := logs.String()
	logged, rejected := map[string]line{}, 0
	for _, text := range strings.Split(strings.TrimSpace(raw), "\n") {
		var l line
		if err := json.Unmarshal([]byte(text), &l); err != nil {
			t.Fatalf("log line is not JSON: %q", text)
		}
		switch l.Msg {
		case "request":
			logged[l.RequestID] = l
		case "request_rejected":
			if l.Reason == "metrics_unauthorized" && l.Level == "WARN" {
				rejected++
			}
		}
	}
	continued, fresh := 0, 0
	for _, l := range logged {
		if len(l.TraceID) != 32 || len(l.SpanID) != 16 || l.SpanID == "00f067aa0ba902b7" {
			t.Fatalf("request logged without a fresh span: %+v", l)
		}
		if l.TraceID == "4bf92f3577b34da6a3ce929d0e0e4736" {
			if l.ParentSpanID != "00f067aa0ba902b7" || l.Route != "/healthz" {
				t.Fatalf("continued trace: %+v", l)
			}
			continued++
		} else if l.ParentSpanID == "" {
			fresh++
		}
	}
	if continued != 1 || fresh != len(logged)-1 || strings.Contains(raw, "injected") {
		t.Fatalf("trace context continued %d, fresh %d of %d:\n%s", continued, fresh, len(logged), raw)
	}
	if len(logged) != len(ids) || rejected != 2 {
		t.Fatalf("logged %d of %d requests, %d rejections:\n%s", len(logged), len(ids), rejected, raw)
	}
	for id, path := range ids {
		l, ok := logged[id]
		if !ok || l.Method != "GET" || l.Status == 0 || l.Duration < 0 || (strings.HasPrefix(path, "/v1/") && !strings.HasPrefix(l.Route, "/v1/tenants/{tenant}/") && l.Route != "unmatched") {
			t.Fatalf("request %s (%s) logged as %+v", id, path, l)
		}
	}
	for _, private := range []string{scope.Tenant, scope.Partner, string(admin.Bytes), token, strings.Repeat("c3", 32), "no-such-route", "horizon_seconds"} {
		if strings.Contains(raw, private) {
			t.Fatalf("request log exposed %q", private)
		}
	}
	if strings.Contains(out, `route="/metrics"`) {
		t.Fatal("scrapes counted as application traffic")
	}
	checkShippedAlertRules(t, out)
	checkShippedDashboard(t, out)
	checkShippedAlertRouting(t)
	// A restored database names another database as its identity, as a
	// dump restored into a new database does: the gauge says 0, which the
	// shipped FreightctlRestoreNotAcknowledged alert pages on, until
	// restore-hold records this database's own identity.
	secret, err := secure.ReadSecret(refs.Admin, 4096)
	if err != nil {
		t.Fatal(err)
	}
	adminDB, err := pgx.Connect(t.Context(), string(secret.Bytes))
	secret.Close()
	if err != nil {
		t.Fatal(err)
	}
	_, err = adminDB.Exec(t.Context(), `UPDATE installation_identity SET database_oid=(SELECT oid FROM pg_database WHERE datname='template1')`)
	adminDB.Close(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if restored := get("/metrics", token, 200); !strings.Contains(restored, "\nfreightctl_restore_acknowledged 0\n") {
		t.Fatalf("an unacknowledged restore was not reported:\n%s", restored)
	}
	if held, err := store.HoldAfterRestore(t.Context(), refs.Admin); err != nil || !held.Restored {
		t.Fatalf("restore-hold: %+v %v", held, err)
	}
	if acknowledged := get("/metrics", token, 200); !strings.Contains(acknowledged, "\nfreightctl_restore_acknowledged 1\n") {
		t.Fatalf("restore-hold did not acknowledge the restore:\n%s", acknowledged)
	}
	// Losing custody storage shows as a dependency down, not a failed scrape.
	if err := service.Disk.Close(); err != nil {
		t.Fatal(err)
	}
	lost := get("/metrics", token, 200)
	if !strings.Contains(lost, `freightctl_dependency_up{dependency="custody_storage"} 0`) || strings.Contains(lost, "freightctl_custody_stored_bytes") {
		t.Fatalf("lost storage not reported:\n%s", lost)
	}
	for i, line := range strings.Split(strings.TrimSuffix(out, "\n"), "\n") {
		if !expositionLine.MatchString(line) {
			t.Fatalf("line %d is not Prometheus text format: %q", i+1, line)
		}
	}
}

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}
func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

var secureIDPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

func secureID(v string) bool { return secureIDPattern.MatchString(v) }

// The shipped rule file is JSON-flow YAML. Every metric a rule names must be
// declared by a real scrape, so a renamed metric cannot silently disable an
// alert. PromQL semantics still need promtool.
func checkShippedAlertRules(t *testing.T, scrape string) {
	t.Helper()
	raw, err := os.ReadFile("../../deploy/prometheus/freightctl-alerts.rules.yml")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Groups []struct {
			Name  string
			Rules []struct {
				Alert, Expr, For string
				Labels           map[string]string
				Annotations      map[string]string
			}
		}
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err = d.Decode(&file); err != nil || len(file.Groups) != 1 || len(file.Groups[0].Rules) < 8 {
		t.Fatalf("rule file: %v", err)
	}
	metric := regexp.MustCompile(`\b(freightctl_[a-z_]+)`)
	seen := map[string]bool{}
	for _, r := range file.Groups[0].Rules {
		if !regexp.MustCompile(`^Freightctl[A-Z][A-Za-z]+$`).MatchString(r.Alert) || seen[r.Alert] || r.Expr == "" ||
			(r.For != "" && !regexp.MustCompile(`^[0-9]+[smh]$`).MatchString(r.For)) ||
			!map[string]bool{"critical": true, "warning": true, "info": true}[r.Labels["severity"]] ||
			r.Annotations["summary"] == "" || r.Annotations["description"] == "" || len(r.Labels) != 1 || len(r.Annotations) != 2 {
			t.Fatalf("malformed rule %+v", r)
		}
		seen[r.Alert] = true
		names := metric.FindAllString(r.Expr, -1)
		if len(names) == 0 {
			t.Fatalf("%s names no freightctl metric", r.Alert)
		}
		for _, name := range names {
			if !strings.Contains(scrape, "# TYPE "+name+" ") {
				t.Fatalf("%s references %s, which the server does not export", r.Alert, name)
			}
		}
	}
}

// The shipped Alertmanager file must send every shipped severity to a
// named webhook receiver whose URL and token come from mounted files (never
// inline), and its inhibit rule must name alerts that exist.
func checkShippedAlertRouting(t *testing.T) {
	t.Helper()
	var rules struct {
		Groups []struct {
			Rules []struct {
				Alert  string
				Labels map[string]string
			}
		}
	}
	for _, name := range []string{"freightctl-alerts.rules.yml", "freightctl-attention.rules.yml", "freightctl-canary.rules.yml", "freightctl-certificates.rules.yml"} {
		rulesRaw, err := os.ReadFile("../../deploy/prometheus/" + name)
		if err != nil {
			t.Fatal(err)
		}
		var one struct {
			Groups []struct {
				Rules []struct {
					Alert  string
					Labels map[string]string
				}
			}
		}
		if err = json.Unmarshal(rulesRaw, &one); err != nil {
			t.Fatal(err)
		}
		rules.Groups = append(rules.Groups, one.Groups...)
	}
	raw, err := os.ReadFile("../../deploy/alertmanager/freightctl-alertmanager.yml")
	if err != nil {
		t.Fatal(err)
	}
	type webhook struct {
		URL          string `json:"url"`
		URLFile      string `json:"url_file"`
		SendResolved bool   `json:"send_resolved"`
		MaxAlerts    int    `json:"max_alerts"`
		HTTPConfig   struct {
			Authorization struct {
				Type            string `json:"type"`
				Credentials     string `json:"credentials"`
				CredentialsFile string `json:"credentials_file"`
			} `json:"authorization"`
			FollowRedirects *bool `json:"follow_redirects"`
		} `json:"http_config"`
	}
	type route struct {
		Receiver       string   `json:"receiver"`
		GroupBy        []string `json:"group_by"`
		GroupWait      string   `json:"group_wait"`
		GroupInterval  string   `json:"group_interval"`
		RepeatInterval string   `json:"repeat_interval"`
		Matchers       []string `json:"matchers"`
		Routes         []route  `json:"routes"`
	}
	var file struct {
		Route        route `json:"route"`
		InhibitRules []struct {
			SourceMatchers []string `json:"source_matchers"`
			TargetMatchers []string `json:"target_matchers"`
			Equal          []string `json:"equal"`
		} `json:"inhibit_rules"`
		Receivers []struct {
			Name           string    `json:"name"`
			WebhookConfigs []webhook `json:"webhook_configs"`
		} `json:"receivers"`
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err = d.Decode(&file); err != nil {
		t.Fatalf("alertmanager file: %v", err)
	}
	receivers := map[string]bool{}
	for _, r := range file.Receivers {
		if len(r.WebhookConfigs) != 1 {
			t.Fatalf("receiver %s: want one webhook", r.Name)
		}
		w := r.WebhookConfigs[0]
		a := w.HTTPConfig.Authorization
		if w.URL != "" || !strings.HasPrefix(w.URLFile, "/etc/alertmanager/secrets/") || a.Credentials != "" || a.Type != "Bearer" ||
			!strings.HasPrefix(a.CredentialsFile, "/etc/alertmanager/secrets/") || !w.SendResolved || w.MaxAlerts < 1 || w.MaxAlerts > 100 ||
			w.HTTPConfig.FollowRedirects == nil || *w.HTTPConfig.FollowRedirects {
			t.Fatalf("receiver %s must read its URL and bearer token from mounted files, bound batch size, and refuse redirects: %+v", r.Name, w)
		}
		receivers[r.Name] = true
	}
	// Grouping by job keeps one tenant's attention scrape from being folded
	// into another's page.
	if !receivers[file.Route.Receiver] || file.Route.GroupWait == "" || file.Route.RepeatInterval == "" || !slices.Contains(file.Route.GroupBy, "job") {
		t.Fatalf("root route: %+v", file.Route)
	}
	// Which receiver each severity reaches through the first matching child.
	bySeverity := map[string]string{}
	for _, child := range file.Route.Routes {
		if !receivers[child.Receiver] || len(child.Routes) != 0 {
			t.Fatalf("child route: %+v", child)
		}
		for _, m := range child.Matchers {
			if sev, ok := strings.CutPrefix(m, `severity="`); ok {
				if _, dup := bySeverity[strings.TrimSuffix(sev, `"`)]; !dup {
					bySeverity[strings.TrimSuffix(sev, `"`)] = child.Receiver
				}
			}
		}
	}
	alerts := map[string]bool{}
	for _, g := range rules.Groups {
		for _, r := range g.Rules {
			alerts[r.Alert] = true
			if got := bySeverity[r.Labels["severity"]]; got == "" {
				t.Fatalf("%s severity %q has no explicit route", r.Alert, r.Labels["severity"])
			}
		}
	}
	if bySeverity["critical"] != "freightctl-page" || bySeverity["warning"] == "freightctl-page" {
		t.Fatalf("critical must page and warning must not: %v", bySeverity)
	}
	name := regexp.MustCompile(`^alertname="(Freightctl[A-Za-z]+)"$`)
	for _, in := range file.InhibitRules {
		for _, m := range append(append([]string{}, in.SourceMatchers...), in.TargetMatchers...) {
			if got := name.FindStringSubmatch(m); got == nil || !alerts[got[1]] {
				t.Fatalf("inhibit matcher %q names no shipped alert", m)
			}
		}
		if len(in.Equal) == 0 {
			t.Fatalf("inhibit rule without equal labels would silence every instance: %+v", in)
		}
	}
}

// The shipped Grafana dashboard must query only metrics a real scrape
// declares, with unique panel IDs and a non-overlapping 24-column layout.
func checkShippedDashboard(t *testing.T, scrape string) {
	t.Helper()
	raw, err := os.ReadFile("../../deploy/grafana/freightctl-overview.json")
	if err != nil {
		t.Fatal(err)
	}
	var d struct {
		UID, Title string
		Panels     []struct {
			ID          int
			Type, Title string
			Description string
			GridPos     struct{ H, W, X, Y int }
			Datasource  struct{ Type, UID string }
			Targets     []struct{ RefID, Expr string }
		}
	}
	if json.Unmarshal(raw, &d) != nil || d.UID != "freightctl-overview" || len(d.Panels) < 8 {
		t.Fatal("dashboard does not decode")
	}
	metric := regexp.MustCompile(`\b((?:freightctl|go)_[a-z_]+)`)
	ids, cells := map[int]bool{}, map[[2]int]int{}
	for _, p := range d.Panels {
		if ids[p.ID] || p.Title == "" || p.Description == "" || p.Datasource.Type != "prometheus" || p.Datasource.UID != "${datasource}" ||
			!map[string]bool{"stat": true, "gauge": true, "timeseries": true}[p.Type] || len(p.Targets) == 0 ||
			p.GridPos.W < 1 || p.GridPos.H < 1 || p.GridPos.X < 0 || p.GridPos.X+p.GridPos.W > 24 || p.GridPos.Y < 0 {
			t.Fatalf("malformed panel %+v", p)
		}
		ids[p.ID] = true
		for x := p.GridPos.X; x < p.GridPos.X+p.GridPos.W; x++ {
			for y := p.GridPos.Y; y < p.GridPos.Y+p.GridPos.H; y++ {
				if other, taken := cells[[2]int{x, y}]; taken {
					t.Fatalf("panels %d and %d overlap", other, p.ID)
				}
				cells[[2]int{x, y}] = p.ID
			}
		}
		for _, target := range p.Targets {
			for _, name := range metric.FindAllString(target.Expr, -1) {
				base := name
				for _, suffix := range []string{"_bucket", "_sum", "_count"} {
					if trimmed := strings.TrimSuffix(name, suffix); trimmed != name && strings.Contains(scrape, "# TYPE "+trimmed+" histogram") {
						base = trimmed
					}
				}
				if !strings.Contains(scrape, "# TYPE "+base+" ") {
					t.Fatalf("panel %q queries %s, which the server does not export", p.Title, name)
				}
			}
		}
	}
}

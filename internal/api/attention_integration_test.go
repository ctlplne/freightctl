//go:build integration

package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/audit"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
)

func TestAttentionHTTPSFiltersSectionsByCallerPermission(t *testing.T) {
	service, scope, admin, _ := browserAPI(t, time.Minute)
	server := httptest.NewTLSServer(New(service, &audit.Service{DB: service.DB}))
	t.Cleanup(server.Close)
	server.Client().Timeout = 10 * time.Second
	cookie, csrf := loginBrowser(t, server, scope, admin)
	path := "/v1/tenants/" + scope.Tenant + "/partners/" + scope.Partner + "/attention"
	_, raw := exchangeAPIRequest(t, server, "GET", path+"?horizon_seconds=7200", cookie, nil, nil, 200)
	var a store.Attention
	if json.Unmarshal(raw, &a) != nil || a.Horizon != 7200 || len(a.Sections) != 12 {
		t.Fatalf("attention: %s", raw)
	}
	for _, s := range a.Sections {
		if !s.Visible || s.Items == nil {
			t.Fatalf("administrator section hidden: %s", raw)
		}
	}
	for _, bad := range []string{"60", "7776001", "07200", "1e4", "x"} {
		exchangeAPIRequest(t, server, "GET", path+"?horizon_seconds="+bad, cookie, nil, nil, 400)
	}
	reader, _ := exchangeAPIParticipant(t, server, "/v1/tenants/"+scope.Tenant+"/partners/"+scope.Partner, cookie, csrf, []string{"read", "list"})
	_, raw = exchangeAPIRequest(t, server, "GET", path, nil, map[string]string{"Authorization": "Bearer " + string(reader.Bytes)}, nil, 200)
	if json.Unmarshal(raw, &a) != nil || a.Horizon != 86400 || len(a.Sections) != 12 {
		t.Fatalf("reader attention: %s", raw)
	}
	for _, s := range a.Sections {
		if s.Visible || len(s.Items) != 0 {
			t.Fatalf("reader saw %s: %s", s.Kind, raw)
		}
	}
	exchangeAPIRequest(t, server, "GET", path, nil, nil, nil, 401)
}

// The attention list as Prometheus gauges: counts by section and state word
// under the caller's own permissions, never IDs or labels.
func TestAttentionMetricsCountByStateUnderCallerPermission(t *testing.T) {
	service, scope, admin, _ := browserAPI(t, time.Minute)
	server := httptest.NewTLSServer(New(service, &audit.Service{DB: service.DB}))
	t.Cleanup(server.Close)
	server.Client().Timeout = 10 * time.Second
	ctx := context.Background()
	soon := time.Now().UTC().Add(2 * time.Hour).Truncate(time.Microsecond)
	expiring := store.AccountCommand{Operation: "create", ID: secure.NewID(), CredentialHash: secure.Digest([]byte("attention-metrics")),
		Policy: &store.AccountPolicy{Label: "Private partner label", Root: "/", Permissions: []string{"read"}, ExpiresAt: &soon}}
	if _, err := service.DB.ChangeAccount(ctx, scope, "attention-metrics-account", expiring); err != nil {
		t.Fatal(err)
	}
	d, err := service.DB.CreateActivityReportDefinition(ctx, scope, store.ActivityReportDefinitionInput{RequestKey: "attention-metrics-definition", Name: "Metrics", Kinds: []string{"AttentionFixture"}, WindowSeconds: 60})
	if err != nil {
		t.Fatal(err)
	}
	overdue, err := service.DB.CreateActivityReportSchedule(ctx, scope, store.ActivityReportScheduleInput{RequestKey: "attention-metrics-overdue", DefinitionID: d.ID,
		FirstDue: time.Now().UTC().Truncate(time.Second).Add(-400 * time.Second).Format(time.RFC3339), EverySeconds: 3600, GraceSeconds: 60})
	if err != nil {
		t.Fatal(err)
	}
	path := "/v1/tenants/" + scope.Tenant + "/partners/" + scope.Partner + "/attention/metrics"
	bearer := map[string]string{"Authorization": "Bearer " + string(admin.Bytes)}
	resp, raw := exchangeAPIRequest(t, server, "GET", path, nil, bearer, nil, 200)
	if resp.Header.Get("Content-Type") != "text/plain; version=0.0.4; charset=utf-8" || resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("headers: %v", resp.Header)
	}
	body := string(raw)
	for _, want := range []string{
		"freightctl_attention_horizon_seconds 86400\n",
		`freightctl_attention_items{kind="credential_expiry",state="expires_soon"} 1` + "\n",
		// The longest state word the database emits must survive as a label.
		`freightctl_attention_items{kind="report_schedule_overdue",state="no_worker_claimed"} 1` + "\n",
		`freightctl_attention_section_items{kind="held_files"} 0` + "\n",
		`freightctl_attention_truncated{kind="delivery_attention"} 0` + "\n",
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("missing %q in:\n%s", want, body)
		}
	}
	for _, kind := range []string{"credential_expiry", "report_schedule_overdue", "report_windows_missed", "delivery_attention", "held_files", "collection_missing", "arrival_missing", "partner_certificate_expiry", "guest_registration_requests", "accounts_stopping", "stop_notices_failed", "storage_near_limit"} {
		if !strings.Contains(body, `freightctl_attention_visible{kind="`+kind+`"} 1`+"\n") {
			t.Fatalf("%s not visible to the administrator:\n%s", kind, body)
		}
	}
	for _, private := range []string{scope.Tenant, scope.Partner, expiring.ID, overdue.ID, d.ID, "Private partner label", string(admin.Bytes)} {
		if strings.Contains(body, private) {
			t.Fatalf("attention metrics carried a private value %q:\n%s", private, body)
		}
	}
	checkExposition(t, body, "freightctl_attention_")
	checkShippedAttentionRules(t, body)

	exchangeAPIRequest(t, server, "GET", path+"?horizon_seconds=60", nil, bearer, nil, 400)
	exchangeAPIRequest(t, server, "GET", path, nil, nil, nil, 401)
	_, raw = exchangeAPIRequest(t, server, "GET", path+"?horizon_seconds=7200", nil, bearer, nil, 200)
	if !strings.Contains(string(raw), "freightctl_attention_horizon_seconds 7200\n") {
		t.Fatalf("horizon not applied:\n%s", raw)
	}
	// A caller without authority sees every section as unreadable, with no
	// counts at all: an alarm on it must not mistake "hidden" for "fine".
	cookie, csrf := loginBrowser(t, server, scope, admin)
	reader, _ := exchangeAPIParticipant(t, server, "/v1/tenants/"+scope.Tenant+"/partners/"+scope.Partner, cookie, csrf, []string{"read", "list"})
	_, raw = exchangeAPIRequest(t, server, "GET", path, nil, map[string]string{"Authorization": "Bearer " + string(reader.Bytes)}, nil, 200)
	if strings.Contains(string(raw), "freightctl_attention_items{") || strings.Contains(string(raw), "freightctl_attention_section_items{") ||
		strings.Count(string(raw), "} 0\n") != 2*12 || strings.Contains(string(raw), "_visible{kind=\"held_files\"} 1") {
		t.Fatalf("reader attention metrics:\n%s", raw)
	}
	checkExposition(t, string(raw), "freightctl_attention_")
}

// checkExposition requires text-format grammar: one HELP and TYPE per family
// before its samples, prefixed names, quoted lower-case labels, integer values.
func checkExposition(t *testing.T, body, prefix string) {
	t.Helper()
	sample := regexp.MustCompile(`^(` + prefix + `[a-z_]+)(\{[a-z_]+="[a-z_]+"(,[a-z_]+="[a-z_]+")*\})? [0-9]+$`)
	typed := map[string]bool{}
	for _, line := range strings.Split(strings.TrimSuffix(body, "\n"), "\n") {
		switch {
		case strings.HasPrefix(line, "# HELP "+prefix):
		case strings.HasPrefix(line, "# TYPE "):
			name := strings.Fields(line)[2]
			if typed[name] || strings.Fields(line)[3] != "gauge" {
				t.Fatalf("family %s typed twice or not a gauge:\n%s", name, body)
			}
			typed[name] = true
		default:
			m := sample.FindStringSubmatch(line)
			if m == nil || !typed[m[1]] {
				t.Fatalf("bad sample line %q:\n%s", line, body)
			}
		}
	}
}

// The shipped attention rules may name only families this endpoint exports
// and only kind/state words the database emits.
func checkShippedAttentionRules(t *testing.T, scrape string) {
	t.Helper()
	raw, err := os.ReadFile("../../deploy/prometheus/freightctl-attention.rules.yml")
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
		t.Fatalf("attention rule file: %v", err)
	}
	kinds := map[string]bool{"credential_expiry": true, "report_schedule_overdue": true, "report_windows_missed": true, "delivery_attention": true, "partner_certificate_expiry": true, "held_files": true, "collection_missing": true, "arrival_missing": true, "guest_registration_requests": true, "accounts_stopping": true, "stop_notices_failed": true, "storage_near_limit": true}
	states := map[string]bool{"expires_soon": true, "expired": true, "no_worker_claimed": true, "lease_expired": true, "missed": true, "ambiguous": true,
		"blocked": true, "retry": true, "held": true, "rejected": true, "failed": true, "missed_deadline": true, "deadline_soon": true, "attention": true, "late": true, "missing": true, "stopped": true, "stops_unless_used": true, "relay_refused": true, "relay_unanswered": true, "near_limit": true, "full": true}
	metric := regexp.MustCompile(`\b(freightctl_[a-z_]+)`)
	matcher := regexp.MustCompile(`\b(kind|state)(=~|=)"([^"]*)"`)
	seen := map[string]bool{}
	for _, r := range file.Groups[0].Rules {
		if !regexp.MustCompile(`^Freightctl[A-Z][A-Za-z]+$`).MatchString(r.Alert) || seen[r.Alert] ||
			!regexp.MustCompile(`^[0-9]+[smh]$`).MatchString(r.For) || !map[string]bool{"critical": true, "warning": true, "info": true}[r.Labels["severity"]] ||
			r.Annotations["summary"] == "" || r.Annotations["description"] == "" || len(r.Labels) != 1 || len(r.Annotations) != 2 {
			t.Fatalf("malformed attention rule %+v", r)
		}
		seen[r.Alert] = true
		names := metric.FindAllString(r.Expr, -1)
		if len(names) == 0 {
			t.Fatalf("%s names no freightctl metric", r.Alert)
		}
		for _, name := range names {
			if !strings.Contains(scrape, "# TYPE "+name+" ") {
				t.Fatalf("%s references %s, which the attention endpoint does not export", r.Alert, name)
			}
		}
		for _, m := range matcher.FindAllStringSubmatch(r.Expr, -1) {
			allowed := kinds
			if m[1] == "state" {
				allowed = states
			}
			for _, word := range strings.Split(m[3], "|") {
				if !allowed[word] {
					t.Fatalf("%s matches %s %q, which the database never emits", r.Alert, m[1], word)
				}
			}
		}
	}
}

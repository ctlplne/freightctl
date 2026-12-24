//go:build integration && prometheuspeer

package api

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/audit"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
)

// The stock Prometheus image is pinned by digest in CI. It lints the shipped
// rules and a real scrape, then a real Prometheus server scrapes freightctl
// over TLS with the bearer token.
func TestStockPrometheusLoadsRulesAndScrapesTheTokenProtectedEndpoint(t *testing.T) {
	image := os.Getenv("FREIGHTCTL_PROMETHEUS_IMAGE")
	if !strings.Contains(image, "@sha256:") {
		t.Fatal("digest-pinned FREIGHTCTL_PROMETHEUS_IMAGE required")
	}
	service, scope, admin, _ := browserAPI(t, time.Minute)
	token := strings.Repeat("9f", 32)
	server := httptest.NewUnstartedServer(NewWithOptions(service, &audit.Service{DB: service.DB}, Options{BrowserSessionLifetime: time.Minute, MetricsTokenDigest: secure.Digest([]byte(token))}))
	server.StartTLS()
	t.Cleanup(server.Close)
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	write := func(name string, data []byte) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("ca.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}))
	write("token", []byte(token))
	rules, err := os.ReadFile("../../deploy/prometheus/freightctl-alerts.rules.yml")
	if err != nil {
		t.Fatal(err)
	}
	write("rules.yml", rules)
	attentionRules, err := os.ReadFile("../../deploy/prometheus/freightctl-attention.rules.yml")
	if err != nil {
		t.Fatal(err)
	}
	write("attention.rules.yml", attentionRules)
	// The transfer canary's and the attention list's rules are proven by
	// promtool's own rule unit tests: synthetic series in, exactly the
	// expected alerts out.
	for _, name := range []string{"freightctl-canary.rules.yml", "freightctl-canary.rules.test.yml", "freightctl-attention.rules.yml", "freightctl-attention.rules.test.yml",
		"freightctl-alerts.rules.yml", "freightctl-alerts.rules.test.yml", "freightctl-certificates.rules.yml", "freightctl-certificates.rules.test.yml"} {
		raw, err := os.ReadFile("../../deploy/prometheus/" + name)
		if err != nil {
			t.Fatal(err)
		}
		write(name, raw)
	}
	// The tenant attention scrape uses an ordinary tenant credential, so it
	// counts only what that credential may read.
	write("attention-token", admin.Bytes)
	soon := time.Now().UTC().Add(2 * time.Hour).Truncate(time.Microsecond)
	if _, err = service.DB.ChangeAccount(context.Background(), scope, "prometheus-peer-expiring", store.AccountCommand{Operation: "create", ID: secure.NewID(),
		CredentialHash: secure.Digest([]byte("prometheus-peer-expiring")), Policy: &store.AccountPolicy{Label: "Expiring", Root: "/", Permissions: []string{"read"}, ExpiresAt: &soon}}); err != nil {
		t.Fatal(err)
	}
	attentionPath := "/v1/tenants/" + scope.Tenant + "/partners/" + scope.Partner + "/attention/metrics"
	target := strings.TrimPrefix(server.URL, "https://")
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	promAddress := listener.Addr().String()
	listener.Close()
	uid := strconv.Itoa(os.Getuid()) + ":" + strconv.Itoa(os.Getgid())
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	// Alertmanager runs the shipped routing file unchanged and pages a
	// webhook this test owns, so Prometheus is told where it lives first.
	pages := startStockAlertmanager(t, ctx, uid)
	write("prometheus.yml", []byte(fmt.Sprintf(`{"global":{"scrape_interval":"1s","evaluation_interval":"1s"},"rule_files":["/work/rules.yml","/work/attention.rules.yml"],
"alerting":{"alertmanagers":[{"static_configs":[{"targets":[%q]}]}]},
"scrape_configs":[{"job_name":"freightctl","scheme":"https","metrics_path":"/metrics",
"authorization":{"type":"Bearer","credentials_file":"/work/token"},
"tls_config":{"ca_file":"/work/ca.pem","server_name":"example.com"},
"static_configs":[{"targets":[%q]}]},
{"job_name":"freightctl-attention","scrape_interval":"5s","scheme":"https","metrics_path":%q,
"authorization":{"type":"Bearer","credentials_file":"/work/attention-token"},
"tls_config":{"ca_file":"/work/ca.pem","server_name":"example.com"},
"static_configs":[{"targets":[%q]}]}]}`, pages.address, target, attentionPath, target)))
	docker := func(ctx context.Context, stdin []byte, args ...string) ([]byte, error) {
		base := []string{"run", "--rm", "--network", "host", "--user", uid, "--read-only", "--tmpfs", "/tmp", "--memory", "512m", "--cpus", "1",
			"-v", dir + ":/work:ro", "--entrypoint", args[0]}
		if stdin != nil {
			base = append(base, "-i")
		}
		cmd := exec.CommandContext(ctx, "docker", append(append(base, image), args[1:]...)...)
		if stdin != nil {
			cmd.Stdin = bytes.NewReader(stdin)
		}
		return cmd.CombinedOutput()
	}
	if out, err := docker(ctx, nil, "promtool", "check", "rules", "/work/rules.yml"); err != nil || !strings.Contains(string(out), "SUCCESS: 14 rules found") {
		t.Fatalf("promtool check rules: %v\n%s", err, out)
	}
	if out, err := docker(ctx, nil, "promtool", "check", "rules", "/work/attention.rules.yml"); err != nil || !strings.Contains(string(out), "SUCCESS: 19 rules found") {
		t.Fatalf("promtool check attention rules: %v\n%s", err, out)
	}
	if out, err := docker(ctx, nil, "promtool", "check", "rules", "/work/freightctl-canary.rules.yml"); err != nil || !strings.Contains(string(out), "SUCCESS: 5 rules found") {
		t.Fatalf("promtool check canary rules: %v\n%s", err, out)
	}
	if out, err := docker(ctx, nil, "promtool", "test", "rules", "/work/freightctl-canary.rules.test.yml"); err != nil || !strings.Contains(string(out), "SUCCESS") || strings.Contains(string(out), "FAILED") {
		t.Fatalf("promtool test canary rules: %v\n%s", err, out)
	}
	t.Log("stock promtool proved the transfer canary alert rules against synthetic series")
	if out, err := docker(ctx, nil, "promtool", "test", "rules", "/work/freightctl-attention.rules.test.yml"); err != nil || !strings.Contains(string(out), "SUCCESS") || strings.Contains(string(out), "FAILED") {
		t.Fatalf("promtool test attention rules: %v\n%s", err, out)
	}
	t.Log("stock promtool proved every attention alert fires after its for: and not before, against synthetic series")
	if out, err := docker(ctx, nil, "promtool", "test", "rules", "/work/freightctl-alerts.rules.test.yml"); err != nil || !strings.Contains(string(out), "SUCCESS") || strings.Contains(string(out), "FAILED") {
		t.Fatalf("promtool test certificate rules: %v\n%s", err, out)
	}
	t.Log("stock promtool proved the certificate alerts for serve and for listeners writing --metrics-file")
	if out, err := docker(ctx, nil, "promtool", "check", "rules", "/work/freightctl-certificates.rules.yml"); err != nil || !strings.Contains(string(out), "SUCCESS: 3 rules found") {
		t.Fatalf("promtool check pinned certificate rules: %v\n%s", err, out)
	}
	if out, err := docker(ctx, nil, "promtool", "test", "rules", "/work/freightctl-certificates.rules.test.yml"); err != nil || !strings.Contains(string(out), "SUCCESS") || strings.Contains(string(out), "FAILED") {
		t.Fatalf("promtool test pinned certificate rules: %v\n%s", err, out)
	}
	t.Log("stock promtool proved the pinned certificate alerts that read certificate-report's textfile")
	if out, err := docker(ctx, nil, "promtool", "check", "config", "/work/prometheus.yml"); err != nil {
		t.Fatalf("promtool check config: %v\n%s", err, out)
	}
	request, _ := http.NewRequest("GET", server.URL+"/metrics", nil)
	request.Header.Set("Authorization", "Bearer "+token)
	resp, err := server.Client().Do(request)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("scrape: %v", err)
	}
	scrape, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	resp.Body.Close()
	// promtool exits 0 when clean, 3 when it only has lint notes, and reports
	// "error while linting" when the text format does not parse.
	out, err := docker(ctx, scrape, "promtool", "check", "metrics")
	var exit *exec.ExitError
	if strings.Contains(string(out), "error while linting") || strings.Contains(string(out), "parsing error") ||
		(err != nil && (!errorsAs(err, &exit) || exit.ExitCode() != 3)) {
		t.Fatalf("promtool could not parse the exposition: %v\n%s", err, out)
	}
	t.Logf("promtool check metrics: %s", strings.TrimSpace(string(out)))

	prom := exec.CommandContext(ctx, "docker", "run", "--rm", "--name", "freightctl-prometheus-peer", "--network", "host", "--user", uid, "--read-only", "--tmpfs", "/tmp",
		"--memory", "512m", "--cpus", "1", "-v", dir+":/work:ro", "--entrypoint", "prometheus", image,
		"--config.file=/work/prometheus.yml", "--storage.tsdb.path=/tmp/data", "--web.listen-address="+promAddress)
	var promLog bytes.Buffer
	prom.Stdout, prom.Stderr = &promLog, &promLog
	if err = prom.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = exec.Command("docker", "stop", "--time", "5", "freightctl-prometheus-peer").Run()
		_ = prom.Wait()
	})
	query := func(q string) []json.RawMessage {
		resp, err := http.Get("http://" + promAddress + "/api/v1/query?query=" + url.QueryEscape(q))
		if err != nil {
			return nil
		}
		defer resp.Body.Close()
		var body struct {
			Status string
			Data   struct{ Result []json.RawMessage }
		}
		if json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&body) != nil || body.Status != "success" {
			return nil
		}
		return body.Data.Result
	}
	// The administrator's credential sees every Attention section there is,
	// also the one that comes from the storage and not from PostgreSQL.
	attention, err := service.Attention(ctx, scope, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	visible := 0
	for _, section := range attention.Sections {
		if section.Visible {
			visible++
		}
	}
	if visible != len(attention.Sections) || visible == 0 {
		t.Fatalf("the administrator sees %d of %d Attention sections", visible, len(attention.Sections))
	}
	deadline := time.Now().Add(90 * time.Second)
	for {
		up := query(`up{job="freightctl"} == 1`)
		deps := query(`freightctl_dependency_up == 1`)
		quota := query(`freightctl_custody_quota_bytes == ` + strconv.FormatInt(service.MaxStored, 10))
		rulesLoaded := query(`count(ALERTS) >= 0 or vector(0)`)
		// The expiring credential must reach a real rule evaluation, not
		// only a scrape: the alert stays pending until its for: 5m elapses.
		sections := query(`freightctl_attention_visible{job="freightctl-attention"} == 1`)
		expiring := query(`ALERTS{alertname="FreightctlCredentialExpiring",alertstate=~"pending|firing"}`)
		if len(up) == 1 && len(deps) == 2 && len(quota) == 1 && rulesLoaded != nil && len(sections) == visible && len(expiring) == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("stock Prometheus did not scrape freightctl: up=%d deps=%d quota=%d attention sections=%d of %d expiring alerts=%d\n%s", len(up), len(deps), len(quota), len(sections), visible, len(expiring), promLog.String())
		}
		time.Sleep(time.Second)
	}
	// The rule groups Prometheus actually loaded.
	resp, err = http.Get("http://" + promAddress + "/api/v1/rules")
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	resp.Body.Close()
	if !bytes.Contains(raw, []byte(`"FreightctlDependencyDown"`)) || !bytes.Contains(raw, []byte(`"health":"ok"`)) || bytes.Contains(raw, []byte(`"health":"err"`)) {
		t.Fatalf("rules not loaded healthy: %s", raw)
	}
	if !bytes.Contains(raw, []byte(`"FreightctlExpectedFileMissing"`)) || !bytes.Contains(raw, []byte(`"freightctl-attention"`)) {
		t.Fatalf("attention rules not loaded: %s", raw)
	}
	t.Log("stock Prometheus scraped freightctl over TLS with the bearer token and loaded all rules healthy")
	if grafana := os.Getenv("FREIGHTCTL_GRAFANA_IMAGE"); grafana != "" {
		checkStockGrafanaDashboard(t, ctx, grafana, promAddress)
	}
	// Take custody storage away by moving its directory; a handle that was
	// only closed would heal by itself. The scrape keeps working and reports
	// custody_storage down; after the rule's for: 1m Prometheus fires the
	// shipped alert, and Alertmanager's shipped route pages the receiver.
	if err = os.Rename(service.Disk.Path(), service.Disk.Path()+"-moved"); err != nil {
		t.Fatal(err)
	}
	pages.waitForPage(t, ctx, 4*time.Minute, func(raw []byte) {
		for _, private := range []string{scope.Tenant, scope.Partner, token, pages.token} {
			if private != "" && bytes.Contains(raw, []byte(private)) {
				t.Fatalf("alert page carried a private value: %s", raw)
			}
		}
	})
}

type stockAlertmanager struct {
	address string
	token   string
	got     chan alertPage
	logs    *bytes.Buffer
}

type alertPage struct {
	path string
	raw  []byte
}

// startStockAlertmanager runs digest-pinned stock Alertmanager with the
// shipped routing file, its secrets mounted where that file expects them,
// and a loopback webhook receiver that demands the bearer token.
func startStockAlertmanager(t *testing.T, ctx context.Context, uid string) *stockAlertmanager {
	t.Helper()
	image := os.Getenv("FREIGHTCTL_ALERTMANAGER_IMAGE")
	if !strings.Contains(image, "@sha256:") {
		t.Fatal("digest-pinned FREIGHTCTL_ALERTMANAGER_IMAGE required")
	}
	routing, err := os.ReadFile("../../deploy/alertmanager/freightctl-alertmanager.yml")
	if err != nil {
		t.Fatal(err)
	}
	am := &stockAlertmanager{token: secure.NewID() + secure.NewID(), got: make(chan alertPage, 16), logs: &bytes.Buffer{}}
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.Header.Get("Authorization") != "Bearer "+am.token {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		raw, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		if err != nil {
			http.Error(w, "read", http.StatusBadRequest)
			return
		}
		select {
		case am.got <- alertPage{path: r.URL.Path, raw: raw}:
		default:
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(hook.Close)
	dir, secrets := t.TempDir(), t.TempDir()
	for name, body := range map[string]string{
		filepath.Join(dir, "alertmanager.yml"):             string(routing),
		filepath.Join(secrets, "freightctl-page-url"):      hook.URL + "/page",
		filepath.Join(secrets, "freightctl-ticket-url"):    hook.URL + "/ticket",
		filepath.Join(secrets, "freightctl-webhook-token"): am.token,
	} {
		if err = os.WriteFile(name, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	am.address = listener.Addr().String()
	listener.Close()
	args := func(entrypoint string, rest ...string) []string {
		return append([]string{"run", "--rm", "--network", "host", "--user", uid, "--read-only", "--tmpfs", "/tmp", "--memory", "256m", "--cpus", "1",
			"-v", dir + ":/work:ro", "-v", secrets + ":/etc/alertmanager/secrets:ro", "--entrypoint", entrypoint, image}, rest...)
	}
	if out, err := exec.CommandContext(ctx, "docker", args("amtool", "check-config", "/work/alertmanager.yml")...).CombinedOutput(); err != nil || !strings.Contains(string(out), "SUCCESS") {
		t.Fatalf("amtool check-config: %v\n%s", err, out)
	}
	run := args("alertmanager", "--config.file=/work/alertmanager.yml", "--storage.path=/tmp/am", "--web.listen-address="+am.address, "--cluster.listen-address=")
	run = append(run[:1], append([]string{"--name", "freightctl-alertmanager-peer"}, run[1:]...)...)
	cmd := exec.CommandContext(ctx, "docker", run...)
	cmd.Stdout, cmd.Stderr = am.logs, am.logs
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = exec.Command("docker", "stop", "--time", "5", "freightctl-alertmanager-peer").Run()
		_ = cmd.Wait()
	})
	for deadline := time.Now().Add(60 * time.Second); ; time.Sleep(time.Second) {
		if resp, err := http.Get("http://" + am.address + "/-/ready"); err == nil {
			resp.Body.Close()
			if resp.StatusCode == 200 {
				return am
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("stock Alertmanager did not become ready:\n%s", am.logs.String())
		}
	}
}

// waitForPage requires the critical FreightctlDependencyDown alert for
// custody_storage to reach the page receiver (not the ticket one).
func (am *stockAlertmanager) waitForPage(t *testing.T, ctx context.Context, within time.Duration, check func([]byte)) {
	t.Helper()
	timer := time.NewTimer(within)
	defer timer.Stop()
	for {
		select {
		case page := <-am.got:
			var body struct {
				Version, Status, Receiver string
				Alerts                    []struct {
					Status      string
					Labels      map[string]string
					Annotations map[string]string
				}
			}
			if json.Unmarshal(page.raw, &body) != nil {
				t.Fatalf("webhook body is not Alertmanager JSON: %s", page.raw)
			}
			for _, a := range body.Alerts {
				if a.Labels["alertname"] != "FreightctlDependencyDown" || a.Labels["dependency"] != "custody_storage" || a.Status != "firing" {
					continue
				}
				if page.path != "/page" || body.Receiver != "freightctl-page" || body.Version != "4" || a.Labels["severity"] != "critical" ||
					!strings.Contains(a.Annotations["summary"], "custody_storage") {
					t.Fatalf("dependency alert routed wrong: path=%s %s", page.path, page.raw)
				}
				check(page.raw)
				t.Logf("stock Alertmanager paged %s for FreightctlDependencyDown{dependency=custody_storage}", body.Receiver)
				return
			}
		case <-timer.C:
			t.Fatalf("no page for FreightctlDependencyDown within %s:\n%s", within, am.logs.String())
		case <-ctx.Done():
			t.Fatalf("context ended before the page:\n%s", am.logs.String())
		}
	}
}

// Stock Grafana provisions the shipped dashboard against the running stock
// Prometheus, and every panel query must run through Grafana without error.
func checkStockGrafanaDashboard(t *testing.T, ctx context.Context, image, promAddress string) {
	t.Helper()
	if !strings.Contains(image, "@sha256:") {
		t.Fatal("digest-pinned FREIGHTCTL_GRAFANA_IMAGE required")
	}
	dashboard, err := os.ReadFile("../../deploy/grafana/freightctl-overview.json")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	for _, sub := range []string{"provisioning/datasources", "provisioning/dashboards", "dashboards"} {
		if err = os.MkdirAll(filepath.Join(dir, sub), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err = os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		"provisioning/datasources/prometheus.yaml": fmt.Sprintf(`{"apiVersion":1,"datasources":[{"name":"Prometheus","uid":"freightctl-prom","type":"prometheus","access":"proxy","url":"http://%s","isDefault":true}]}`, promAddress),
		"provisioning/dashboards/freightctl.yaml":  `{"apiVersion":1,"providers":[{"name":"freightctl","type":"file","disableDeletion":true,"options":{"path":"/work/dashboards"}}]}`,
		"dashboards/freightctl-overview.json":      string(dashboard),
	}
	for name, body := range files {
		if err = os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, port, _ := net.SplitHostPort(listener.Addr().String())
	listener.Close()
	password := secure.NewID()
	cmd := exec.CommandContext(ctx, "docker", "run", "--rm", "--name", "freightctl-grafana-peer", "--network", "host", "--memory", "512m", "--cpus", "1",
		"--tmpfs", "/var/lib/grafana", "-v", dir+":/work:ro",
		"-e", "GF_PATHS_PROVISIONING=/work/provisioning", "-e", "GF_SERVER_HTTP_ADDR=127.0.0.1", "-e", "GF_SERVER_HTTP_PORT="+port,
		"-e", "GF_SECURITY_ADMIN_PASSWORD="+password, "-e", "GF_ANALYTICS_REPORTING_ENABLED=false", "-e", "GF_ANALYTICS_CHECK_FOR_UPDATES=false",
		"-e", "GF_ANALYTICS_CHECK_FOR_PLUGIN_UPDATES=false", "-e", "GF_PLUGINS_PREINSTALL_DISABLED=true", "-e", "GF_NEWS_NEWS_FEED_ENABLED=false",
		image)
	var logs bytes.Buffer
	cmd.Stdout, cmd.Stderr = &logs, &logs
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = exec.Command("docker", "stop", "--time", "5", "freightctl-grafana-peer").Run()
		_ = cmd.Wait()
	})
	base := "http://127.0.0.1:" + port
	call := func(method, path string, body []byte) (int, []byte) {
		req, _ := http.NewRequest(method, base+path, bytes.NewReader(body))
		req.SetBasicAuth("admin", password)
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return 0, nil
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
		return resp.StatusCode, raw
	}
	var loaded struct {
		Dashboard struct {
			UID    string
			Panels []struct {
				Title   string
				Targets []struct{ RefID, Expr string }
			}
		}
	}
	for deadline := time.Now().Add(120 * time.Second); ; time.Sleep(time.Second) {
		if code, raw := call("GET", "/api/dashboards/uid/freightctl-overview", nil); code == 200 && json.Unmarshal(raw, &loaded) == nil && len(loaded.Dashboard.Panels) == 10 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("Grafana did not provision the dashboard:\n%s", logs.String())
		}
	}
	withData := 0
	for _, panel := range loaded.Dashboard.Panels {
		for _, target := range panel.Targets {
			body, _ := json.Marshal(map[string]any{"from": "now-5m", "to": "now", "queries": []map[string]any{{
				"refId": target.RefID, "datasource": map[string]string{"type": "prometheus", "uid": "freightctl-prom"}, "expr": target.Expr, "instant": true}}})
			code, raw := call("POST", "/api/ds/query", body)
			var result struct {
				Results map[string]struct {
					Error  string
					Frames []json.RawMessage
				}
			}
			if code != 200 || json.Unmarshal(raw, &result) != nil || result.Results[target.RefID].Error != "" {
				t.Fatalf("panel %q query %q failed in Grafana: %d %s", panel.Title, target.Expr, code, raw)
			}
			if target.Expr == "freightctl_dependency_up" && len(result.Results[target.RefID].Frames) >= 1 {
				withData++
			}
		}
	}
	if withData != 1 {
		t.Fatalf("Grafana returned no dependency series through Prometheus:\n%s", logs.String())
	}
	t.Log("stock Grafana provisioned the dashboard and ran every panel query through stock Prometheus")
}

func errorsAs(err error, target **exec.ExitError) bool { return errors.As(err, target) }

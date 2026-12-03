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
)

// The stock Prometheus image is pinned by digest in CI. It lints the shipped
// rules and a real scrape, then a real Prometheus server scrapes freightctl
// over TLS with the bearer token.
func TestStockPrometheusLoadsRulesAndScrapesTheTokenProtectedEndpoint(t *testing.T) {
	image := os.Getenv("FREIGHTCTL_PROMETHEUS_IMAGE")
	if !strings.Contains(image, "@sha256:") {
		t.Fatal("digest-pinned FREIGHTCTL_PROMETHEUS_IMAGE required")
	}
	service, _, _, _ := browserAPI(t, time.Minute)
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
	target := strings.TrimPrefix(server.URL, "https://")
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	promAddress := listener.Addr().String()
	listener.Close()
	write("prometheus.yml", []byte(fmt.Sprintf(`{"global":{"scrape_interval":"1s","evaluation_interval":"1s"},"rule_files":["/work/rules.yml"],
"scrape_configs":[{"job_name":"freightctl","scheme":"https","metrics_path":"/metrics",
"authorization":{"type":"Bearer","credentials_file":"/work/token"},
"tls_config":{"ca_file":"/work/ca.pem","server_name":"example.com"},
"static_configs":[{"targets":[%q]}]}]}`, target)))
	uid := strconv.Itoa(os.Getuid()) + ":" + strconv.Itoa(os.Getgid())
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
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	if out, err := docker(ctx, nil, "promtool", "check", "rules", "/work/rules.yml"); err != nil || !strings.Contains(string(out), "SUCCESS: 9 rules found") {
		t.Fatalf("promtool check rules: %v\n%s", err, out)
	}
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
	deadline := time.Now().Add(90 * time.Second)
	for {
		up := query(`up{job="freightctl"} == 1`)
		deps := query(`freightctl_dependency_up == 1`)
		quota := query(`freightctl_custody_quota_bytes == ` + strconv.FormatInt(service.MaxStored, 10))
		rulesLoaded := query(`count(ALERTS) >= 0 or vector(0)`)
		if len(up) == 1 && len(deps) == 2 && len(quota) == 1 && rulesLoaded != nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("stock Prometheus did not scrape freightctl: up=%d deps=%d quota=%d\n%s", len(up), len(deps), len(quota), promLog.String())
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
	t.Log("stock Prometheus scraped freightctl over TLS with the bearer token and loaded all rules healthy")
}

func errorsAs(err error, target **exec.ExitError) bool { return errors.As(err, target) }

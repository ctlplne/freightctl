//go:build integration && otelpeer

package api

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/audit"
	"github.com/ctlplne/freightctl/internal/otlp"
)

// A digest-pinned stock OpenTelemetry Collector receives freightctl's
// OTLP/HTTP JSON spans and prints them with its debug exporter.
func TestStockOpenTelemetryCollectorReceivesRequestSpans(t *testing.T) {
	image := os.Getenv("FREIGHTCTL_OTEL_COLLECTOR_IMAGE")
	if !strings.Contains(image, "@sha256:") {
		t.Fatal("digest-pinned FREIGHTCTL_OTEL_COLLECTOR_IMAGE required")
	}
	service, scope, admin, _ := browserAPI(t, time.Minute)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	listener.Close()
	dir := t.TempDir()
	if err = os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	config := fmt.Sprintf(`{"receivers":{"otlp":{"protocols":{"http":{"endpoint":%q}}}},
"exporters":{"debug":{"verbosity":"detailed"}},
"service":{"telemetry":{"metrics":{"level":"none"}},"pipelines":{"traces":{"receivers":["otlp"],"exporters":["debug"]}}}}`, address)
	if err = os.WriteFile(filepath.Join(dir, "collector.yaml"), []byte(config), 0o644); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	uid := strconv.Itoa(os.Getuid()) + ":" + strconv.Itoa(os.Getgid())
	collector := exec.CommandContext(ctx, "docker", "run", "--rm", "--name", "freightctl-otel-peer", "--network", "host", "--user", uid, "--read-only",
		"--memory", "512m", "--cpus", "1", "-v", dir+":/work:ro", image, "--config=/work/collector.yaml")
	var logs bytes.Buffer
	collector.Stdout, collector.Stderr = &logs, &logs
	if err = collector.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = exec.Command("docker", "stop", "--time", "5", "freightctl-otel-peer").Run()
		_ = collector.Wait()
	})
	for deadline := time.Now().Add(60 * time.Second); ; time.Sleep(250 * time.Millisecond) {
		if c, err := net.DialTimeout("tcp", address, time.Second); err == nil {
			c.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("collector did not listen:\n%s", logs.String())
		}
	}
	exporter, err := otlp.New("http://"+address+"/v1/traces", "freightctl", nil)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewTLSServer(NewWithOptions(service, &audit.Service{DB: service.DB}, Options{BrowserSessionLifetime: time.Minute, Spans: exporter}))
	defer server.Close()
	for _, call := range []struct{ path, bearer, traceparent string }{
		{"/healthz", "", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"},
		{"/v1/tenants/" + scope.Tenant + "/partners/" + scope.Partner + "/attention?horizon_seconds=3600", string(admin.Bytes), ""},
	} {
		r, _ := http.NewRequest("GET", server.URL+call.path, nil)
		if call.bearer != "" {
			r.Header.Set("Authorization", "Bearer "+call.bearer)
		}
		if call.traceparent != "" {
			r.Header.Set("traceparent", call.traceparent)
		}
		resp, err := server.Client().Do(r)
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}
	exporter.Close()
	if exporter.Exported.Load() != 2 || exporter.Failed.Load() != 0 || exporter.Dropped.Load() != 0 {
		t.Fatalf("collector did not accept both spans: exported %d failed %d dropped %d\n%s", exporter.Exported.Load(), exporter.Failed.Load(), exporter.Dropped.Load(), logs.String())
	}
	for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(250 * time.Millisecond) {
		out := logs.String()
		if strings.Contains(out, "4bf92f3577b34da6a3ce929d0e0e4736") && strings.Contains(out, "00f067aa0ba902b7") &&
			strings.Contains(out, "GET /healthz") && strings.Contains(out, "GET /v1/tenants/{tenant}/partners/{partner}/attention") &&
			strings.Contains(out, "freightctl") {
			if strings.Contains(out, scope.Tenant) || strings.Contains(out, scope.Partner) || strings.Contains(out, string(admin.Bytes)) {
				t.Fatal("collector output contains tenant identifiers or credentials")
			}
			t.Log("stock OpenTelemetry Collector decoded both spans with the continued trace and route patterns only")
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("collector output lacks the spans:\n%s", out)
		}
	}
}

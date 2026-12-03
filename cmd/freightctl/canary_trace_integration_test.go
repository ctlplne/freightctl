//go:build integration

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/api"
	"github.com/ctlplne/freightctl/internal/audit"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/otlp"
	"github.com/ctlplne/freightctl/internal/store"
)

// TestTransferCanaryTraceJoinsTheServersRequestSpans runs the canary against
// a real freightctl HTTPS server on PostgreSQL, both exporting to one OTLP
// collector. The canary's own CLIENT span and its stderr line name one trace;
// every server request span of the run sits under that span. One search for
// the trace ID finds both sides, and nothing exported names the tenant,
// partner or credential.
func TestTransferCanaryTraceJoinsTheServersRequestSpans(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	adminRef, runtimeRef := os.Getenv("FREIGHTCTL_TEST_ADMIN_FILE"), os.Getenv("FREIGHTCTL_TEST_RUNTIME_FILE")
	if adminRef == "" || runtimeRef == "" {
		t.Fatal("real PostgreSQL references required")
	}
	dir := t.TempDir()
	scope := store.Scope{Tenant: secure.NewID(), Partner: secure.NewID()}
	token := filepath.Join(dir, "canary.token")
	if err := secure.WriteToken(token); err != nil {
		t.Fatal(err)
	}
	if err := store.Provision(ctx, adminRef, scope.Tenant, scope.Partner, token); err != nil {
		t.Fatal(err)
	}
	secret, err := secure.ReadSecret(token, 64)
	if err != nil {
		t.Fatal(err)
	}
	credential := string(secret.Bytes)
	secret.Close()
	disk, err := custody.Open(filepath.Join(dir, "custody"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { disk.Close() })
	db, err := store.Open(ctx, runtimeRef)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Pool.Close)

	var mu sync.Mutex
	var bodies [][]byte
	collector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		mu.Lock()
		bodies = append(bodies, raw)
		mu.Unlock()
	}))
	defer collector.Close()
	serverSpans, err := otlp.New(collector.URL+"/v1/traces", "freightctl-server", collector.Client())
	if err != nil {
		t.Fatal(err)
	}
	service := &custody.Service{DB: db, Disk: disk, MaxFile: 1 << 20, MaxStored: 64 << 20}
	server := httptest.NewTLSServer(api.NewWithOptions(service, &audit.Service{DB: db}, api.Options{BrowserSessionLifetime: time.Minute, Spans: serverSpans}))
	defer server.Close()
	ca := filepath.Join(dir, "ca.pem")
	if err = os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}

	stderr, err := os.CreateTemp(dir, "stderr-*")
	if err != nil {
		t.Fatal(err)
	}
	previous := os.Stderr
	os.Stderr = stderr
	var out bytes.Buffer
	err = runTransferCanary([]string{"--url", server.URL, "--tenant", scope.Tenant, "--partner", scope.Partner, "--token-file", token, "--ca-file", ca,
		"--size-bytes", "4096", "--timeout", "30s", "--otlp-traces-endpoint", collector.URL + "/v1/traces", "--log-format", "json"}, &out)
	os.Stderr = previous
	if err != nil {
		t.Fatalf("canary: %v %s", err, out.Bytes())
	}
	var result canaryResult
	if json.Unmarshal(out.Bytes(), &result) != nil || result.Result != "passed" || result.Cleanup != "deleted" || len(result.TraceID) != 32 {
		t.Fatalf("canary result: %s", out.Bytes())
	}

	// The stderr line names the same trace and nothing private.
	if _, err = stderr.Seek(0, 0); err != nil {
		t.Fatal(err)
	}
	logged, _ := io.ReadAll(io.LimitReader(stderr, 64<<10))
	lines := strings.Split(strings.TrimSpace(string(logged)), "\n")
	var line map[string]any
	if len(lines) != 1 || json.Unmarshal([]byte(lines[0]), &line) != nil || line["msg"] != "outbound" || line["trace_id"] != result.TraceID ||
		line["operation"] != "freightctl transfer canary" || line["failed"] != false || line["parent_span_id"] != nil {
		t.Fatalf("worker log line: %s", logged)
	}

	// The ordinary command entry point gives every worker the same switches:
	// delivery-work opens its attempt span before looking the delivery up, so
	// even an unknown delivery leaves one failed line naming its own trace.
	workerErr, err := os.CreateTemp(dir, "worker-stderr-*")
	if err != nil {
		t.Fatal(err)
	}
	os.Stderr = workerErr
	err = run([]string{"delivery-work", "-dsn-file", runtimeRef, "-token-file", token, "-tenant", scope.Tenant, "-partner", scope.Partner,
		"-storage", filepath.Join(dir, "custody"), "-delivery-id", secure.NewID(), "-log-format", "json"})
	os.Stderr = previous
	if err == nil {
		t.Fatal("unknown delivery worked")
	}
	if _, err = workerErr.Seek(0, 0); err != nil {
		t.Fatal(err)
	}
	logged, _ = io.ReadAll(io.LimitReader(workerErr, 64<<10))
	var attempt map[string]any
	if strings.Count(string(logged), "\n") != 1 || json.Unmarshal(logged, &attempt) != nil || attempt["operation"] != "freightctl delivery attempt" ||
		attempt["failed"] != true || attempt["level"] != "WARN" || attempt["trace_id"] == result.TraceID || len(attempt["trace_id"].(string)) != 32 {
		t.Fatalf("delivery worker line: %s", logged)
	}

	// Without the switch a worker stays as quiet as before: the serve default
	// of json does not apply to other commands.
	quiet, err := os.CreateTemp(dir, "quiet-stderr-*")
	if err != nil {
		t.Fatal(err)
	}
	os.Stderr = quiet
	err = run([]string{"delivery-work", "-dsn-file", runtimeRef, "-token-file", token, "-tenant", scope.Tenant, "-partner", scope.Partner,
		"-storage", filepath.Join(dir, "custody"), "-delivery-id", secure.NewID()})
	os.Stderr = previous
	if st, _ := quiet.Stat(); err == nil || st.Size() != 0 {
		t.Fatalf("worker without -log-format wrote %d stderr bytes (err %v)", st.Size(), err)
	}

	serverSpans.Close()
	mu.Lock()
	defer mu.Unlock()
	var spans []map[string]any
	for _, body := range bodies {
		if bytes.Contains(body, []byte(scope.Tenant)) || bytes.Contains(body, []byte(scope.Partner)) || bytes.Contains(body, []byte(credential)) {
			t.Fatal("exported span carries tenant, partner or credential")
		}
		var req struct {
			ResourceSpans []struct {
				ScopeSpans []struct{ Spans []map[string]any }
			}
		}
		if json.Unmarshal(body, &req) != nil {
			t.Fatalf("collector got non-OTLP JSON: %s", body)
		}
		for _, rs := range req.ResourceSpans {
			for _, ss := range rs.ScopeSpans {
				spans = append(spans, ss.Spans...)
			}
		}
	}
	var client map[string]any
	var routes []string
	for _, s := range spans {
		if s["traceId"] != result.TraceID {
			t.Fatalf("span outside the canary's trace: %v", s)
		}
		if s["kind"] == float64(otlp.KindClient) {
			if client != nil {
				t.Fatal("more than one canary span")
			}
			client = s
		}
	}
	if client == nil || client["name"] != "freightctl transfer canary" || client["spanId"] != line["span_id"] || client["parentSpanId"] != nil && client["parentSpanId"] != "" {
		t.Fatalf("canary CLIENT span: %v", client)
	}
	for _, s := range spans {
		if s["kind"] == float64(otlp.KindServer) {
			if s["parentSpanId"] != client["spanId"] {
				t.Fatalf("server span is not the canary's child: %v", s)
			}
			routes = append(routes, s["name"].(string))
		}
	}
	if len(routes) != 3 || !strings.HasPrefix(routes[0], "POST ") || !strings.HasPrefix(routes[1], "GET ") || !strings.HasSuffix(routes[2], "/deletion") {
		t.Fatalf("server spans of the run: %v", routes)
	}
}

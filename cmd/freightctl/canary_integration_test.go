//go:build integration

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/api"
	"github.com/ctlplne/freightctl/internal/audit"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/store"
)

// TestTransferCanaryProvesARealRoundTrip runs the command against the real
// HTTPS API, PostgreSQL and custody storage. A pass means bytes went in,
// came back identical and were deleted; every failure names its stage, and
// the Prometheus textfile keeps the last real success time.
func TestTransferCanaryProvesARealRoundTrip(t *testing.T) {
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
	bearer := "Bearer " + string(secret.Bytes)
	scope.TokenHash = secure.Digest(secret.Bytes)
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
	service := &custody.Service{DB: db, Disk: disk, MaxFile: 1 << 20, MaxStored: 64 << 20}
	handler := api.New(service, &audit.Service{DB: db})
	server := httptest.NewTLSServer(handler)
	t.Cleanup(server.Close)
	ca := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	metrics := filepath.Join(dir, "freightctl_canary.prom")
	canary := func(origin, caFile, tokenFile string, extra ...string) (*canaryResult, error) {
		t.Helper()
		var out bytes.Buffer
		args := append([]string{"--url", origin, "--tenant", scope.Tenant, "--partner", scope.Partner, "--token-file", tokenFile, "--ca-file", caFile, "--metrics-file", metrics, "--size-bytes", "4096", "--timeout", "30s"}, extra...)
		err := runTransferCanary(args, &out)
		var r canaryResult
		if out.Len() > 0 {
			if jerr := json.Unmarshal(out.Bytes(), &r); jerr != nil {
				t.Fatalf("result is not JSON: %s", out.Bytes())
			}
			if strings.Contains(out.String(), bearer[7:]) {
				t.Fatal("result leaked the canary credential")
			}
		}
		return &r, err
	}
	gauge := func(name string) string {
		t.Helper()
		raw, err := os.ReadFile(metrics)
		if err != nil {
			t.Fatal(err)
		}
		for _, line := range strings.Split(string(raw), "\n") {
			if v, ok := strings.CutPrefix(line, name+" "); ok {
				return v
			}
		}
		t.Fatalf("%s missing from %s", name, raw)
		return ""
	}
	gone := func(id string) {
		t.Helper()
		view, err := db.FileRetention(ctx, scope, id)
		if err != nil || view.State != "deleted" {
			t.Fatalf("canary bytes not deleted: %+v %v", view, err)
		}
	}

	// 1. A healthy server passes and cleans up after itself.
	r, err := canary(server.URL, ca, token)
	if err != nil || r.Result != "passed" || r.Cleanup != "deleted" || r.FailedStage != "" || r.Size != 4096 || len(r.SHA256) != 64 {
		t.Fatalf("healthy run: %+v %v", r, err)
	}
	for _, stage := range []string{"upload", "download", "delete"} {
		if _, ok := r.Seconds[stage]; !ok {
			t.Fatalf("stage %s not timed: %+v", stage, r)
		}
	}
	gone(r.FileID)
	firstSuccess := gauge("freightctl_transfer_canary_last_success_timestamp_seconds")
	if gauge("freightctl_transfer_canary_success") != "1" || gauge("freightctl_transfer_canary_cleanup_ok") != "1" || firstSuccess != gauge("freightctl_transfer_canary_last_run_timestamp_seconds") {
		t.Fatal("healthy metrics wrong")
	}
	if st, err := os.Stat(metrics); err != nil || st.Mode().Perm() != 0o644 {
		t.Fatalf("metrics file mode: %v %v", st, err)
	}
	// Each run sends fresh random bytes under a fresh key: never a replay.
	again, err := canary(server.URL, ca, token, "--delete=false")
	if err != nil || again.Result != "passed" || again.Cleanup != "kept" || again.FileID == r.FileID || again.SHA256 == r.SHA256 {
		t.Fatalf("second run replayed or failed: %+v %v", again, err)
	}
	if view, err := db.FileRetention(ctx, scope, again.FileID); err != nil || view.State == "deleted" {
		t.Fatalf("--delete=false removed bytes: %+v %v", view, err)
	}
	lastSuccess := gauge("freightctl_transfer_canary_last_success_timestamp_seconds")

	// 2. A server that returns altered bytes fails at download, even though
	// every HTTP status was 200 and internal health is unaffected.
	time.Sleep(1100 * time.Millisecond) // a later run gets a later whole-second timestamp
	flipping := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Method != http.MethodGet {
			handler.ServeHTTP(w, req)
			return
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		body := rec.Body.Bytes()
		if len(body) > 0 {
			body[len(body)/2] ^= 0x01
		}
		for k, v := range rec.Header() {
			w.Header()[k] = v
		}
		w.WriteHeader(rec.Code)
		w.Write(body)
	}))
	flipping.TLS = server.TLS
	flipping.StartTLS()
	t.Cleanup(flipping.Close)
	r, err = canary(flipping.URL, ca, token)
	if err == nil || r.Result != "failed" || r.FailedStage != "download" || r.Refusal != "integrity_mismatch" || r.Cleanup != "not_attempted" {
		t.Fatalf("altered bytes: %+v %v", r, err)
	}
	if gauge("freightctl_transfer_canary_success") != "0" || gauge("freightctl_transfer_canary_last_success_timestamp_seconds") != lastSuccess || gauge("freightctl_transfer_canary_last_run_timestamp_seconds") == lastSuccess {
		t.Fatal("failure must keep the last real success time and advance the run time")
	}

	// A receipt that names other bytes than were sent is not an acceptance.
	lying := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		body := rec.Body.Bytes()
		if req.Method == http.MethodPost && strings.HasSuffix(req.URL.Path, "/files") {
			var out map[string]any
			if err := json.Unmarshal(body, &out); err != nil {
				t.Error(err)
			}
			file, ok := out["file"].(map[string]any)
			if !ok {
				t.Error("acceptance has no file")
			} else {
				file["sha256"] = strings.Repeat("0", 64)
			}
			body, _ = json.Marshal(out)
		}
		for k, v := range rec.Header() {
			w.Header()[k] = v
		}
		w.Header().Del("Content-Length")
		w.WriteHeader(rec.Code)
		w.Write(body)
	}))
	lying.TLS = server.TLS
	lying.StartTLS()
	t.Cleanup(lying.Close)
	r, err = canary(lying.URL, ca, token)
	if err == nil || r.FailedStage != "upload" || r.Refusal != "acceptance_mismatch" {
		t.Fatalf("lying receipt: %+v %v", r, err)
	}

	// 3. A listener with a certificate outside the CA bundle stops the run
	// before any credential is sent.
	otherCert, otherKey := filepath.Join(dir, "other.crt"), filepath.Join(dir, "other.key")
	if err := secure.DevCertificate(otherCert, otherKey); err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	other := &http.Server{TLSConfig: secure.TLSConfig(), ReadHeaderTimeout: 5 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		t.Error("canary reached a listener it must not trust")
	})}
	go other.ServeTLS(listener, otherCert, otherKey)
	t.Cleanup(func() { other.Close() })
	r, err = canary("https://"+listener.Addr().String(), ca, token)
	if err == nil || r.FailedStage != "upload" || r.Refusal != "connection" {
		t.Fatalf("untrusted listener: %+v %v", r, err)
	}

	// 4. A credential the server does not know is refused at upload with the server's code.
	wrong := filepath.Join(dir, "wrong.token")
	if err := secure.WriteToken(wrong); err != nil {
		t.Fatal(err)
	}
	r, err = canary(server.URL, ca, wrong)
	if err == nil || r.FailedStage != "upload" || !strings.HasPrefix(r.Refusal, "unauth") && r.Refusal != "permission_denied" {
		t.Fatalf("unknown credential: %+v %v", r, err)
	}

	// 5. A retention minimum on the canary partner defers cleanup without
	// turning a good transfer into an outage.
	req, _ := http.NewRequestWithContext(ctx, "PUT", server.URL+"/v1/tenants/"+scope.Tenant+"/partners/"+scope.Partner+"/retention/policy", strings.NewReader(`{"expected_revision":0,"minimum_seconds":86400,"expire_after_seconds":null}`))
	req.Header.Set("Authorization", bearer)
	req.Header.Set("Idempotency-Key", "canary-test-policy")
	req.Header.Set("Content-Type", "application/json")
	resp, err := server.Client().Do(req)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("policy: %v %v", resp, err)
	}
	resp.Body.Close()
	r, err = canary(server.URL, ca, token)
	if err != nil || r.Result != "passed" || r.Cleanup != "deferred" || r.Refusal != "cleanup_retention_period_active" {
		t.Fatalf("retained canary: %+v %v", r, err)
	}
	if gauge("freightctl_transfer_canary_success") != "1" || gauge("freightctl_transfer_canary_cleanup_ok") != "0" {
		t.Fatal("deferred cleanup metrics wrong")
	}

	// 6. Unsafe inputs are refused before any connection.
	for _, bad := range [][]string{
		{"--url", "http://" + strings.TrimPrefix(server.URL, "https://")},
		{"--url", server.URL + "/v1"},
		{"--size-bytes", "0"},
		{"--size-bytes", "16777217"},
		{"--timeout", "11m"},
	} {
		args := append([]string{"--url", server.URL, "--tenant", scope.Tenant, "--partner", scope.Partner, "--token-file", token, "--ca-file", ca}, bad...)
		if err := runTransferCanary(args, &bytes.Buffer{}); err != errCanaryInput {
			t.Fatalf("%v accepted: %v", bad, err)
		}
	}
}

//go:build integration

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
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

// TestSupportBundleDescribesTheDatabaseWithoutItsSecrets records real
// PostgreSQL facts three ways: through the runtime reference (ready, the
// exact schema, a near clock), through the privileged administrator
// reference (refused by name at the runtime_role check, as serve would
// refuse it), and through an unreachable reference. No reference's
// password reaches the bundle.
func TestSupportBundleDescribesTheDatabaseWithoutItsSecrets(t *testing.T) {
	adminRef, runtimeRef := os.Getenv("FREIGHTCTL_TEST_ADMIN_FILE"), os.Getenv("FREIGHTCTL_TEST_RUNTIME_FILE")
	if adminRef == "" || runtimeRef == "" {
		t.Fatal("real PostgreSQL references required")
	}
	dir := t.TempDir()
	unreachable := filepath.Join(dir, "unreachable.dsn")
	if err := os.WriteFile(unreachable, []byte("postgres://freightctl:not-the-password@127.0.0.1:1/freightctl?connect_timeout=2"), 0o600); err != nil {
		t.Fatal(err)
	}
	describe := func(name, ref string) (store.Diagnosis, []byte) {
		t.Helper()
		output := filepath.Join(dir, name+".zip")
		if err := runSupportBundle([]string{"-output", output, "-dsn-file", ref}, io.Discard, io.Discard); err != nil {
			t.Fatal(name, err)
		}
		entries := readBundle(t, output)
		var system supportSystem
		if err := json.Unmarshal(entries["system.json"], &system); err != nil || system.Database == nil {
			t.Fatalf("%s system: %s", name, entries["system.json"])
		}
		return *system.Database, entries["system.json"]
	}
	runtime, raw := describe("runtime", runtimeRef)
	if !runtime.Reachable || runtime.FailedCheck != "" || runtime.AppliedSchema != store.SchemaVersion() || runtime.BinarySchema != store.SchemaVersion() ||
		runtime.ServerVersion == "" || runtime.ClockSkewMillis > 5000 || runtime.ClockSkewMillis < -5000 {
		t.Fatalf("runtime: %s", raw)
	}
	admin, raw := describe("admin", adminRef)
	if !admin.Reachable || admin.FailedCheck != "runtime_role" || admin.AppliedSchema != store.SchemaVersion() {
		t.Fatalf("admin: %s", raw)
	}
	gone, raw := describe("unreachable", unreachable)
	if gone.Reachable || gone.FailedCheck != "database" || gone.AppliedSchema != 0 || strings.Contains(string(raw), "not-the-password") {
		t.Fatalf("unreachable: %s", raw)
	}
	for _, ref := range []string{adminRef, runtimeRef} {
		secret, err := os.ReadFile(ref)
		if err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"runtime", "admin"} {
			b, err := os.ReadFile(filepath.Join(dir, name+".zip"))
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(b), strings.TrimSpace(string(secret))) {
				t.Fatal("a database reference reached the bundle")
			}
		}
	}
}

// TestSupportBundleCarriesRealServerLogsWithoutTheirSecrets serves the real
// HTTPS API on real PostgreSQL with its JSON request log written to a file,
// sends an authorized request, a refused one with a wrong bearer token and a
// public one carrying a link secret, and bundles that log. The request lines
// arrive whole; no credential or link secret does.
func TestSupportBundleCarriesRealServerLogsWithoutTheirSecrets(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	adminRef, runtimeRef := os.Getenv("FREIGHTCTL_TEST_ADMIN_FILE"), os.Getenv("FREIGHTCTL_TEST_RUNTIME_FILE")
	if adminRef == "" || runtimeRef == "" {
		t.Fatal("real PostgreSQL references required")
	}
	dir := t.TempDir()
	scope := store.Scope{Tenant: secure.NewID(), Partner: secure.NewID()}
	tokenPath := filepath.Join(dir, "admin")
	if err := secure.WriteToken(tokenPath); err != nil {
		t.Fatal(err)
	}
	if err := store.Provision(ctx, adminRef, scope.Tenant, scope.Partner, tokenPath); err != nil {
		t.Fatal(err)
	}
	token, err := secure.ReadSecret(tokenPath, 64)
	if err != nil {
		t.Fatal(err)
	}
	defer token.Close()
	db, err := store.Open(ctx, runtimeRef)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Pool.Close)
	disk, err := custody.Open(filepath.Join(dir, "custody"))
	if err != nil {
		t.Fatal(err)
	}
	defer disk.Close()
	logPath := filepath.Join(dir, "serve.log")
	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	service := &custody.Service{DB: db, Disk: disk, MaxFile: 1 << 20, MaxStored: 1 << 30, NamespaceMaxEntries: 1000}
	metricsTokenFile := filepath.Join(dir, "metrics.token")
	if err = secure.WriteToken(metricsTokenFile); err != nil {
		t.Fatal(err)
	}
	metricsToken, err := secure.ReadSecret(metricsTokenFile, 64)
	if err != nil {
		t.Fatal(err)
	}
	defer metricsToken.Close()
	server := httptest.NewTLSServer(api.NewWithOptions(service, &audit.Service{DB: db}, api.Options{BrowserSessionLifetime: 10 * time.Minute,
		Logger: slog.New(slog.NewJSONHandler(logFile, nil)), MetricsTokenDigest: secure.Digest(metricsToken.Bytes)}))
	defer server.Close()
	serveCA, err := secure.NativeProofCertificatePEM(server.Certificate().Raw)
	if err != nil {
		t.Fatal(err)
	}
	caFile := filepath.Join(dir, "serve-ca.pem")
	if err = os.WriteFile(caFile, serveCA, 0o600); err != nil {
		t.Fatal(err)
	}
	client := server.Client()
	var last string
	call := func(method, path, bearer string, body []byte) int {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, method, server.URL+path, bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
		last = string(b)
		return resp.StatusCode
	}
	wrong := strings.Repeat("cd", 32)
	linkSecret := strings.Repeat("ef", 32)
	base := "/v1/tenants/" + scope.Tenant + "/partners/" + scope.Partner
	if code := call("GET", base+"/attention", string(token.Bytes), nil); code != 200 {
		t.Fatal("authorized attention answered", code, last)
	}
	if code := call("GET", base+"/attention", wrong, nil); code != 401 {
		t.Fatal("a wrong bearer token answered", code)
	}
	if code := call("POST", "/v1/shared/"+scope.Tenant+"/"+scope.Partner+"/registration-forms/"+secure.NewID()+"/view", "", []byte(`{"secret":"`+linkSecret+`"}`)); code != 404 {
		t.Fatal("an unknown sign-up form answered", code)
	}
	// The bundle is made while serve still answers, so it also snapshots the
	// real /metrics with the scrape token.
	output := filepath.Join(dir, "bundle.zip")
	var stdout bytes.Buffer
	if err = runSupportBundle([]string{"-output", output, "-log-file", logPath, "-dsn-file", runtimeRef, "-storage", filepath.Join(dir, "custody"),
		"-metrics-url", server.URL + "/metrics", "-metrics-token-file", metricsTokenFile, "-metrics-ca-file", caFile}, &stdout, io.Discard); err != nil {
		t.Fatal(err)
	}
	server.Close()
	if err = logFile.Close(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(logPath)
	if err != nil || bytes.Count(raw, []byte(`"msg":"request"`)) < 3 {
		t.Fatalf("the server wrote no request lines: %s", raw)
	}
	entries := readBundle(t, output)
	log := string(entries["logs/01-serve.log"])
	if strings.Count(log, `"msg":"request"`) < 3 || !strings.Contains(log, `"status":401`) || !strings.Contains(log, `"status":404`) {
		t.Fatalf("the bundle lost request lines:\n%s", log)
	}
	bundle, err := os.ReadFile(output)
	if err != nil {
		t.Fatal(err)
	}
	metricsText := string(entries["metrics.txt"])
	if !strings.Contains(metricsText, "# TYPE freightctl_http_in_flight gauge") || !strings.Contains(metricsText, "freightctl_http_requests_total") {
		t.Fatalf("the bundle's /metrics snapshot:\n%.400s", metricsText)
	}
	everything := log + string(entries["system.json"]) + string(entries["manifest.json"]) + metricsText + stdout.String()
	for _, secret := range []string{string(token.Bytes), wrong, linkSecret, string(metricsToken.Bytes)} {
		if strings.Contains(everything, secret) || bytes.Contains(bundle, []byte(secret)) {
			t.Fatal("a credential or link secret reached the bundle")
		}
	}
	var system supportSystem
	if json.Unmarshal(entries["system.json"], &system) != nil || system.Database == nil || system.Database.FailedCheck != "" || system.Custody == nil || system.Custody.FreeBytes <= 0 ||
		system.Metrics == nil || system.Metrics.Error != "" || system.Metrics.SHA256 != secure.Digest([]byte(metricsText)) {
		t.Fatalf("system: %s", entries["system.json"])
	}
}

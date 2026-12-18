package main

import (
	"bytes"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	secure "github.com/ctlplne/freightctl/internal/crypto"
)

// A support bundle can carry a snapshot of serve's /metrics, fetched with
// the scrape token over verified HTTPS. A refused or unreachable scrape is
// recorded and the bundle is still made, since bundles are made when
// things break; a plain-HTTP URL or a missing token is refused up front.
func TestSupportBundleSnapshotsMetricsOrSaysWhyNot(t *testing.T) {
	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "metrics.token")
	if err := secure.WriteToken(tokenFile); err != nil {
		t.Fatal(err)
	}
	token, err := secure.ReadSecret(tokenFile, 64)
	if err != nil {
		t.Fatal(err)
	}
	bearer := "Bearer " + string(token.Bytes)
	token.Close()
	exposition := "# HELP freightctl_http_in_flight Admitted HTTPS requests now running.\n# TYPE freightctl_http_in_flight gauge\nfreightctl_http_in_flight 1\n"
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/metrics" || r.Header.Get("Authorization") != bearer {
			http.Error(w, "metrics_unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "text/plain; version=0.0.4")
		w.Write([]byte(exposition))
	}))
	defer server.Close()
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	caFile := filepath.Join(dir, "serve-ca.pem")
	if err = os.WriteFile(caFile, ca, 0o600); err != nil {
		t.Fatal(err)
	}
	run := func(name string, extra ...string) (map[string][]byte, supportSystem) {
		t.Helper()
		output := filepath.Join(dir, name+".zip")
		var stdout, stderr bytes.Buffer
		if err := runSupportBundle(append([]string{"-output", output, "-dsn-file", ""}, extra...), &stdout, &stderr); err != nil {
			t.Fatal(name, err, stderr.String())
		}
		entries := readBundle(t, output)
		var system supportSystem
		if err := json.Unmarshal(entries["system.json"], &system); err != nil {
			t.Fatal(err)
		}
		return entries, system
	}
	entries, system := run("with-metrics", "-metrics-url", server.URL+"/metrics", "-metrics-token-file", tokenFile, "-metrics-ca-file", caFile)
	if string(entries["metrics.txt"]) != exposition || system.Metrics == nil || system.Metrics.Error != "" || system.Metrics.SHA256 != secure.Digest([]byte(exposition)) {
		t.Fatalf("metrics snapshot: %q %+v", entries["metrics.txt"], system.Metrics)
	}
	var manifest supportManifest
	if json.Unmarshal(entries["manifest.json"], &manifest) != nil {
		t.Fatal("manifest")
	}
	listed := false
	for _, e := range manifest.Entries {
		listed = listed || e.Name == "metrics.txt" && e.SHA256 == secure.Digest([]byte(exposition))
	}
	if !listed {
		t.Fatal("the manifest does not list the metrics snapshot")
	}
	// A wrong token, and an untrusted server, leave a bundle that says why.
	other := filepath.Join(dir, "other.token")
	if err = secure.WriteToken(other); err != nil {
		t.Fatal(err)
	}
	if entries, system = run("refused", "-metrics-url", server.URL+"/metrics", "-metrics-token-file", other, "-metrics-ca-file", caFile); entries["metrics.txt"] != nil || system.Metrics.Error != "metrics_status_401" {
		t.Fatalf("refused scrape: %+v", system.Metrics)
	}
	if entries, system = run("untrusted", "-metrics-url", server.URL+"/metrics", "-metrics-token-file", tokenFile); entries["metrics.txt"] != nil || system.Metrics.Error != "metrics_unreachable" {
		t.Fatalf("untrusted server: %+v", system.Metrics)
	}
	var stdout, stderr bytes.Buffer
	for _, bad := range [][]string{{"-metrics-url", "http://127.0.0.1:1/metrics", "-metrics-token-file", tokenFile}, {"-metrics-url", server.URL + "/metrics"}} {
		if err = runSupportBundle(append([]string{"-output", filepath.Join(dir, "never.zip"), "-dsn-file", ""}, bad...), &stdout, &stderr); err == nil {
			t.Fatalf("accepted %v", bad)
		}
	}
}

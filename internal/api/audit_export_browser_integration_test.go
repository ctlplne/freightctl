//go:build integration && sharebrowser && (linux || darwin)

package api

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/audit"
	secure "github.com/ctlplne/freightctl/internal/crypto"
)

// TestAuditExportNativeBrowser serves the embedded UI from the real HTTPS
// API on real PostgreSQL with a configured audit identity (four events a
// segment) and drives it with a real sandboxed Chromium-family browser: an
// auditor exports the signed audit records from Audit history and the
// browser saves one tar file. Stock tar unpacks it and the stock-OpenSSL
// verifier accepts every segment, the chain and the completeness against
// the separately kept public key, holding at least the twelve recorded
// events.
func TestAuditExportNativeBrowser(t *testing.T) {
	service, scope, adminToken, _ := browserAPI(t, 10*time.Minute)
	ctx, cancel := context.WithTimeout(t.Context(), 150*time.Second)
	defer cancel()
	private, err := os.MkdirTemp("../../.private", "freightctl-browser-audit-export-")
	if err != nil {
		t.Fatal(err)
	}
	if private, err = filepath.Abs(private); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if !t.Failed() {
			if err := os.RemoveAll(private); err != nil {
				t.Error(err)
			}
		}
	})
	key, public := filepath.Join(private, "audit.key"), filepath.Join(private, "audit.pub")
	if err = secure.GenerateAuditIdentity(key, public); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 12; i++ {
		tx, err := service.DB.Begin(ctx, scope)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = tx.Append(ctx, "BrowserAuditRecorded", secure.NewID(), map[string]int{"n": i}); err != nil {
			t.Fatal(err)
		}
		if err = tx.Tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}
	certFile, keyFile := filepath.Join(private, "tls.crt"), filepath.Join(private, "tls.key")
	if err = secure.DevCertificate(certFile, keyFile); err != nil {
		t.Fatal(err)
	}
	_, tlsConfig, err := secure.NativeProofTLS(certFile, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(NewWithOptions(service, &audit.Service{DB: service.DB, KeyFile: key, MaxEvents: 4}, Options{BrowserSessionLifetime: 10 * time.Minute}))
	server.TLS = tlsConfig
	server.Config.ReadHeaderTimeout = 5 * time.Second
	server.StartTLS()
	defer server.Close()
	credential := filepath.Join(private, "admin.credential")
	if len(adminToken.Bytes) != 64 {
		t.Fatal("the fixture administrator's credential is not a 64-byte token")
	}
	if err = os.WriteFile(credential, adminToken.Bytes, 0o600); err != nil {
		t.Fatal(err)
	}
	download := filepath.Join(private, "audit-export.tar")
	config, result := filepath.Join(private, "config.json"), filepath.Join(private, "result.json")
	wire, _ := json.Marshal(map[string]any{"origin": server.URL, "certificate_der": base64.StdEncoding.EncodeToString(server.Certificate().Raw),
		"tenant": scope.Tenant, "partner": scope.Partner, "credential": credential, "download": download, "result": result})
	if err = os.WriteFile(config, wire, 0o600); err != nil {
		t.Fatal(err)
	}
	log, err := os.OpenFile(filepath.Join(private, "browser.log"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	child := exec.CommandContext(ctx, "node", "../../scripts/audit-export-browser.mjs", config)
	child.Cancel = func() error { return child.Process.Signal(os.Interrupt) }
	child.WaitDelay = 5 * time.Second
	child.Stdout, child.Stderr = log, log
	runErr := child.Run()
	var observed struct {
		Phase    string `json:"phase"`
		Browser  string `json:"browser"`
		Node     string `json:"node"`
		Saved    bool   `json:"saved"`
		File     string `json:"file"`
		Axe      int    `json:"accessibility"`
		External int    `json:"external_requests"`
	}
	raw, _ := os.ReadFile(result)
	if json.Unmarshal(raw, &observed) != nil || runErr != nil || observed.Phase != "complete" || !observed.Saved || observed.Axe != 2 || observed.External != 0 {
		t.Fatalf("native audit export proof failed at %q (%v), protected log %s", observed.Phase, runErr, filepath.Base(private))
	}
	// Stock tar unpacks it; the stock-OpenSSL verifier checks it.
	unpacked := filepath.Join(private, "unpacked")
	if err = os.Mkdir(unpacked, 0o700); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("tar", "-xf", download, "-C", unpacked).CombinedOutput(); err != nil {
		t.Fatalf("stock tar: %v %s", err, out)
	}
	verified, err := exec.Command("python3", "-I", "../../scripts/verify-audit-segments.py", "--segments-dir", unpacked, "--trusted-key", public,
		"--tenant", scope.Tenant, "--partner", scope.Partner).Output()
	var v map[string]any
	if err != nil || json.Unmarshal(verified, &v) != nil || v["verified"] != true || v["segments"].(float64) < 3 || v["event_count"].(float64) < 12 {
		t.Fatalf("the stock verifier refused the browser's export: %v %s", err, verified)
	}
	t.Logf("sandboxed %s, Node %s: the browser saved %s; stock tar unpacked it and stock OpenSSL verified %v segments holding %v events; %d axe checks",
		observed.Browser, observed.Node, observed.File, v["segments"], v["event_count"], observed.Axe)
}

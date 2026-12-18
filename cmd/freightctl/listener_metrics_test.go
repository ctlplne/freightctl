package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
)

// A listener without /metrics writes, for node_exporter's textfile
// collector, exactly when the certificate partners see expires. The file is
// replaced whole and world-readable for the collector, a later start with a
// new certificate replaces it, and an unreadable certificate stops the
// listener instead of leaving a warning that could never fire.
func TestListenerCertificateMetricsReportTheExpiryPartnersSee(t *testing.T) {
	dir := t.TempDir()
	cert, key := filepath.Join(dir, "listener.crt"), filepath.Join(dir, "listener.key")
	notAfter := time.Date(2027, 3, 1, 12, 0, 0, 0, time.UTC)
	if err := secure.DevCertificateValid(cert, key, notAfter.Add(-48*time.Hour), notAfter); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "listener.prom")
	if err := writeListenerCertificateMetrics(out, "serve-ftps", cert); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	want := fmt.Sprintf("freightctl_tls_certificate_expiry_timestamp_seconds{listener=\"serve-ftps\"} %d\n", notAfter.Unix())
	if !strings.HasPrefix(string(raw), "# HELP freightctl_tls_certificate_expiry_timestamp_seconds ") || !strings.Contains(string(raw), "\n# TYPE freightctl_tls_certificate_expiry_timestamp_seconds gauge\n") ||
		!strings.HasSuffix(string(raw), want) || strings.Count(string(raw), "\n") != 3 {
		t.Fatalf("textfile:\n%s", raw)
	}
	if st, err := os.Stat(out); err != nil || st.Mode().Perm() != 0o644 {
		t.Fatalf("textfile mode: %v %v", st.Mode(), err)
	}
	renewed := notAfter.Add(90 * 24 * time.Hour)
	renewedCert := filepath.Join(dir, "renewed.crt")
	if err = secure.DevCertificateValid(renewedCert, filepath.Join(dir, "renewed.key"), notAfter, renewed); err != nil {
		t.Fatal(err)
	}
	if err = writeListenerCertificateMetrics(out, "serve-ftps", renewedCert); err != nil {
		t.Fatal(err)
	}
	if raw, _ = os.ReadFile(out); !strings.HasSuffix(string(raw), fmt.Sprintf("} %d\n", renewed.Unix())) {
		t.Fatalf("a restart with a renewed certificate did not replace the textfile:\n%s", raw)
	}
	if err = writeListenerCertificateMetrics(out, "serve-ftps", filepath.Join(dir, "missing.crt")); err == nil {
		t.Fatal("an unreadable certificate was accepted")
	}
	if again, _ := os.ReadFile(out); string(again) != string(raw) {
		t.Fatal("a failed write changed the textfile")
	}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".freightctl-listener-") {
			t.Fatal("a staging file was left behind:", e.Name())
		}
	}
	for command, want := range map[string]bool{"serve-ftps": true, "serve-oftp2": true, "serve-pesit": true, "serve-smtps": true, "serve": false, "serve-sftp": false, "delivery-worker": false} {
		if tlsListener(command) != want {
			t.Errorf("tlsListener(%q) = %t", command, !want)
		}
	}
}

//go:build integration && (linux || darwin)

package main

import (
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
)

// TestServeReloadsItsCertificateWithoutDroppingADownload replaces the HTTPS
// certificate of a running serve, like changing the name plate on a shop
// door while customers are inside: stock curl is downloading 6 MiB slowly
// when the files are replaced and SIGHUP arrives; the download finishes with
// the exact bytes, new connections get the new certificate (curl trusting
// only the old one is refused), and /metrics reports the new expiry. A key
// that does not match, an expired certificate and a key file others can
// read are each refused and logged, and the new certificate stays.
func TestServeReloadsItsCertificateWithoutDroppingADownload(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Minute)
	defer cancel()
	adminRef, runtimeRef := os.Getenv("FREIGHTCTL_TEST_ADMIN_FILE"), os.Getenv("FREIGHTCTL_TEST_RUNTIME_FILE")
	if adminRef == "" || runtimeRef == "" {
		t.Fatal("real PostgreSQL references required")
	}
	if _, err := exec.LookPath("curl"); err != nil {
		t.Fatal("stock curl is required")
	}
	dir := privateCLIDirectory(t)
	path := func(name string) string { return filepath.Join(dir, name) }
	root, _ := filepath.Abs("../..")
	binary := path("freightctl")
	build := exec.CommandContext(ctx, "sh", "scripts/go.sh", "build", "-o", binary, "./cmd/freightctl")
	build.Dir = root
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v %s", err, out)
	}
	for _, name := range []string{"admin.token", "metrics.token"} {
		if err := secure.WriteToken(path(name)); err != nil {
			t.Fatal(err)
		}
	}
	scope := store.Scope{Tenant: secure.NewID(), Partner: secure.NewID()}
	if err := store.Provision(ctx, adminRef, scope.Tenant, scope.Partner, path("admin.token")); err != nil {
		t.Fatal(err)
	}
	read := func(name string) []byte {
		t.Helper()
		b, err := os.ReadFile(path(name))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	now := time.Now()
	issue := func(name string, notBefore, notAfter time.Time) {
		t.Helper()
		if err := secure.DevCertificateValid(path(name+".crt"), path(name+".key"), notBefore, notAfter); err != nil {
			t.Fatal(err)
		}
	}
	issue("a", now.Add(-time.Minute), now.Add(24*time.Hour))
	bExpiry := now.Add(48 * time.Hour)
	issue("b", now.Add(-time.Minute), bExpiry)
	issue("expired", now.Add(-48*time.Hour), now.Add(-24*time.Hour))
	place := func(cert, key string, keyMode os.FileMode) {
		t.Helper()
		if err := os.WriteFile(path("tls.crt"), read(cert), 0o600); err != nil {
			t.Fatal(err)
		}
		os.Remove(path("tls.key"))
		if err := os.WriteFile(path("tls.key"), read(key), keyMode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path("tls.key"), keyMode); err != nil {
			t.Fatal(err)
		}
	}
	place("a.crt", "a.key", 0o600)

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	listener.Close()
	base := "https://" + address + "/v1/tenants/" + scope.Tenant + "/partners/" + scope.Partner
	if err = os.WriteFile(path("admin.header"), []byte("Authorization: Bearer "+string(read("admin.token"))+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(path("metrics.header"), []byte("Authorization: Bearer "+string(read("metrics.token"))+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	logFile, err := os.Create(path("serve.log"))
	if err != nil {
		t.Fatal(err)
	}
	defer logFile.Close()
	daemon := exec.CommandContext(ctx, binary, "serve", "--dsn-file", runtimeRef, "--storage", path("custody"), "--listen", address,
		"--cert", path("tls.crt"), "--key", path("tls.key"), "--metrics-token-file", path("metrics.token"), "--log-format", "json")
	daemon.Stdout, daemon.Stderr = logFile, logFile
	if err = daemon.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { daemon.Process.Signal(os.Interrupt); daemon.Wait() })
	curl := func(ca, header string, args ...string) ([]byte, int) {
		t.Helper()
		all := append([]string{"--silent", "--show-error", "--fail", "--max-time", "60", "--noproxy", "*", "--cacert", path(ca), "-H", "@" + path(header)}, args...)
		out, err := exec.CommandContext(ctx, "curl", all...).Output()
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			return out, exit.ExitCode()
		}
		if err != nil {
			t.Fatal(err)
		}
		return out, 0
	}
	for deadline := time.Now().Add(15 * time.Second); ; time.Sleep(100 * time.Millisecond) {
		if _, code := curl("a.crt", "admin.header", "https://"+address+"/v1/tenants/"+scope.Tenant+"/partners/"+scope.Partner+"/identity"); code == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("serve did not answer")
		}
	}
	payload := make([]byte, 6<<20)
	secure.FillRandom(payload)
	if err = os.WriteFile(path("payload.bin"), payload, 0o600); err != nil {
		t.Fatal(err)
	}
	if out, code := curl("a.crt", "admin.header", "-X", "PUT", "-T", path("payload.bin"), "-H", "Content-Type: application/octet-stream",
		"-H", "X-Content-SHA256: "+secure.Digest(payload), "-H", "X-File-Size: "+strconv.Itoa(len(payload)), "-H", "Idempotency-Key: tls-reload-upload",
		base+"/namespace/file?path=/big.bin"); code != 0 {
		t.Fatalf("upload: %d %s", code, out)
	}

	// A slow download is under way when the certificate is replaced.
	download := exec.CommandContext(ctx, "curl", "--silent", "--show-error", "--fail", "--max-time", "60", "--noproxy", "*", "--cacert", path("a.crt"),
		"-H", "@"+path("admin.header"), "--limit-rate", "1M", "-o", path("got.bin"), base+"/namespace/file?path=/big.bin")
	if err = download.Start(); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(15 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		if st, err := os.Stat(path("got.bin")); err == nil && st.Size() >= 512<<10 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the download never got going")
		}
	}
	place("b.crt", "b.key", 0o600)
	if err = daemon.Process.Signal(syscall.SIGHUP); err != nil {
		t.Fatal(err)
	}
	identity := "https://" + address + "/v1/tenants/" + scope.Tenant + "/partners/" + scope.Partner + "/identity"
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		if _, code := curl("b.crt", "admin.header", identity); code == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("new connections did not get the new certificate")
		}
	}
	if _, code := curl("a.crt", "admin.header", identity); code != 60 {
		t.Fatalf("curl trusting only the old certificate: exit %d, want 60", code)
	}
	if err = download.Wait(); err != nil {
		t.Fatal("the download in progress did not survive the reload", err)
	}
	if got := read("got.bin"); !bytes.Equal(got, payload) {
		t.Fatalf("the download in progress differs: %d of %d bytes", len(got), len(payload))
	}
	metrics, code := curl("b.crt", "metrics.header", "https://"+address+"/metrics")
	if want := "freightctl_tls_certificate_expiry_timestamp_seconds " + strconv.FormatInt(bExpiry.Unix(), 10); code != 0 || !strings.Contains(string(metrics), want) {
		t.Fatalf("metrics after the reload lack %q", want)
	}

	// Replacements that would make things worse are refused and logged.
	refusals := func() int { return strings.Count(string(read("serve.log")), `"event":"tls_reload_refused"`) }
	for i, bad := range []struct{ cert, key string }{{"a.crt", "b.key"}, {"expired.crt", "expired.key"}, {"a.crt", "a.key"}} {
		mode := os.FileMode(0o600)
		if i == 2 {
			mode = 0o644 // a private key others can read
		}
		place(bad.cert, bad.key, mode)
		if err = daemon.Process.Signal(syscall.SIGHUP); err != nil {
			t.Fatal(err)
		}
		for deadline := time.Now().Add(10 * time.Second); refusals() < i+1; time.Sleep(50 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("reload %d was not refused: %s", i, read("serve.log"))
			}
		}
		if _, code := curl("b.crt", "admin.header", identity); code != 0 {
			t.Fatalf("a refused reload %d changed the certificate", i)
		}
	}
	if n := strings.Count(string(read("serve.log")), `"event":"tls_reloaded"`); n != 1 {
		t.Fatalf("%d successful reloads logged, want 1", n)
	}
}

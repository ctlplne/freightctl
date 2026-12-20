//go:build integration && (linux || darwin)

package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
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

// TestServeFTPSReloadsItsCertificateWhileATransferRuns renews serve-ftps's
// certificate while stock curl downloads 6 MiB slowly over FTPS. The
// session keeps the certificate it started with, so its data connections
// still resume its TLS session and the download finishes with the exact
// bytes; a new session gets the new certificate (curl trusting only the old
// one is refused); the --metrics-file expiry follows; and a key that does
// not match is refused and logged while the new certificate stays.
func TestServeFTPSReloadsItsCertificateWhileATransferRuns(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Minute)
	defer cancel()
	adminRef, runtimeRef := os.Getenv("FREIGHTCTL_TEST_ADMIN_FILE"), os.Getenv("FREIGHTCTL_TEST_RUNTIME_FILE")
	if adminRef == "" || runtimeRef == "" {
		t.Fatal("real PostgreSQL references required")
	}
	// FTPS data connections must resume the control session's TLS 1.3
	// session; stock curl does that when built on OpenSSL.
	if version, err := exec.Command("curl", "--version").Output(); err != nil || !bytes.Contains(bytes.SplitN(version, []byte("\n"), 2)[0], []byte("OpenSSL/")) {
		t.Fatal("stock curl built on OpenSSL must be first on PATH for FTPS data connections", err)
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
	if err := secure.WriteToken(path("admin.token")); err != nil {
		t.Fatal(err)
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
	bExpiry := now.Add(48 * time.Hour)
	for name, notAfter := range map[string]time.Time{"a": now.Add(24 * time.Hour), "b": bExpiry} {
		if err := secure.DevCertificateValid(path(name+".crt"), path(name+".key"), now.Add(-time.Minute), notAfter); err != nil {
			t.Fatal(err)
		}
	}
	place := func(cert, key string) {
		t.Helper()
		if err := os.WriteFile(path("ftps.crt"), read(cert), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path("ftps.key"), read(key), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	place("a.crt", "a.key")
	if err := os.WriteFile(path("curl.config"), []byte("user = \""+scope.Tenant+"/"+scope.Partner+":"+string(read("admin.token"))+"\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	logFile, err := os.Create(path("ftps.log"))
	if err != nil {
		t.Fatal(err)
	}
	defer logFile.Close()
	daemon := exec.Command(binary, "serve-ftps", "--dsn-file", runtimeRef, "--storage", path("custody"), "--listen", "127.0.0.1:0",
		"--cert", path("ftps.crt"), "--key", path("ftps.key"), "--max-file-bytes", "16777216", "--max-stored-bytes", "67108864", "--metrics-file", path("listener.prom"))
	daemon.Stderr = logFile
	stdout, _ := daemon.StdoutPipe()
	if err = daemon.Start(); err != nil {
		t.Fatal(err)
	}
	exited := make(chan error, 1)
	t.Cleanup(func() { daemon.Process.Kill(); <-exited })
	lines := bufio.NewScanner(stdout)
	listening := lines.Scan() && strings.Contains(lines.Text(), "listening on")
	go func() { io.Copy(io.Discard, stdout); exited <- daemon.Wait() }()
	if !listening {
		t.Fatalf("serve-ftps did not report its listener: %q", lines.Text())
	}
	address := strings.Fields(lines.Text())[5]
	curl := func(ca string, args ...string) *exec.Cmd {
		return exec.CommandContext(ctx, "curl", append([]string{"--disable", "--config", path("curl.config"), "--silent", "--show-error", "--ssl-reqd",
			"--cacert", path(ca), "--disable-eprt", "--max-time", "60"}, args...)...)
	}
	exit := func(cmd *exec.Cmd) int {
		t.Helper()
		err := cmd.Run()
		var e *exec.ExitError
		if errors.As(err, &e) {
			return e.ExitCode()
		}
		if err != nil {
			t.Fatal(err)
		}
		return 0
	}
	payload := make([]byte, 6<<20)
	secure.FillRandom(payload)
	if err = os.WriteFile(path("payload.bin"), payload, 0o600); err != nil {
		t.Fatal(err)
	}
	if code := exit(curl("a.crt", "-T", path("payload.bin"), "ftp://"+address+"/big.bin")); code != 0 {
		t.Fatalf("upload over FTPS: exit %d", code)
	}

	download := curl("a.crt", "--limit-rate", "1M", "--output", path("got.bin"), "ftp://"+address+"/big.bin")
	var stderr bytes.Buffer
	download.Stderr = &stderr
	if err = download.Start(); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(15 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		if st, err := os.Stat(path("got.bin")); err == nil && st.Size() >= 512<<10 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the FTPS download never got going")
		}
	}
	place("b.crt", "b.key")
	if err = daemon.Process.Signal(syscall.SIGHUP); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(10 * time.Second); exit(curl("b.crt", "--list-only", "ftp://"+address+"/")) != 0; time.Sleep(100 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("a new FTPS session did not get the new certificate")
		}
	}
	if code := exit(curl("a.crt", "--list-only", "ftp://"+address+"/")); code != 60 {
		t.Fatalf("curl trusting only the old certificate: exit %d, want 60", code)
	}
	if err = download.Wait(); err != nil {
		t.Fatalf("the FTPS download in progress did not survive the reload: %v %s", err, stderr.String())
	}
	if got := read("got.bin"); !bytes.Equal(got, payload) {
		t.Fatalf("the FTPS download in progress differs: %d of %d bytes", len(got), len(payload))
	}
	if want := `freightctl_tls_certificate_expiry_timestamp_seconds{listener="serve-ftps"} ` + strconv.FormatInt(bExpiry.Unix(), 10); !strings.Contains(string(read("listener.prom")), want) {
		t.Fatalf("the listener metrics file lacks %q", want)
	}

	place("a.crt", "b.key")
	if err = daemon.Process.Signal(syscall.SIGHUP); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(10 * time.Second); !strings.Contains(string(read("ftps.log")), `"event":"tls_reload_refused"`); time.Sleep(50 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("a mismatched pair was not refused")
		}
	}
	if code := exit(curl("b.crt", "--list-only", "ftp://"+address+"/")); code != 0 {
		t.Fatalf("a refused reload changed the certificate: exit %d", code)
	}
	logged := string(read("ftps.log"))
	if strings.Count(logged, `"event":"tls_reloaded"`) != 1 || !strings.Contains(logged, `"listener":"serve-ftps"`) {
		t.Fatalf("reload log: %s", logged)
	}
}

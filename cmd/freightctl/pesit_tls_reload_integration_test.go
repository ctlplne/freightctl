//go:build integration && (linux || darwin)

package main

import (
	"bufio"
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/store"
)

// TestServePeSITReloadsItsCertificate renews serve-pesit's TLS certificate
// on SIGHUP: stock openssl s_client verifying the old certificate succeeds
// before and fails after, verifying the new one succeeds after, and a key
// that does not match is refused and logged while the new one stays.
func TestServePeSITReloadsItsCertificate(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
	defer cancel()
	adminRef, runtimeRef := os.Getenv("FREIGHTCTL_TEST_ADMIN_FILE"), os.Getenv("FREIGHTCTL_TEST_RUNTIME_FILE")
	if adminRef == "" || runtimeRef == "" {
		t.Fatal("real PostgreSQL references required")
	}
	if _, err := exec.LookPath("openssl"); err != nil {
		t.Fatal("stock openssl is required")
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
	if err := secure.WriteToken(path("writer.token")); err != nil {
		t.Fatal(err)
	}
	scope := store.Scope{Tenant: secure.NewID(), Partner: secure.NewID()}
	if err := store.Provision(ctx, adminRef, scope.Tenant, scope.Partner, path("writer.token")); err != nil {
		t.Fatal(err)
	}
	token, err := secure.ReadSecret(path("writer.token"), 64)
	if err != nil {
		t.Fatal(err)
	}
	scope.TokenHash = secure.Digest(token.Bytes)
	token.Close()
	db, err := store.Open(ctx, runtimeRef)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Pool.Close)
	disk, err := custody.Open(path("custody"))
	if err != nil {
		t.Fatal(err)
	}
	service := &custody.Service{DB: db, Disk: disk, MaxFile: 1 << 20, MaxStored: 8 << 20}
	for i, folder := range []string{"/inbound", "/inbound/waarp"} {
		if _, err = service.PathCommand(ctx, scope, "pesit-folder-"+string(rune('a'+i)), store.PathCommand{Operation: "mkdir", Path: folder}); err != nil {
			t.Fatal(err)
		}
	}
	disk.Close()
	config := `{"schema_version":1,"server_id":"FREIGHTCTL","partners":[{"requester_id":"WAARPC","password_sha256":"` + secure.Digest([]byte("PASSWORD")) + `","directory":"/inbound/waarp"}],"sync_interval_kb":64,"sync_window":4}`
	if err = os.WriteFile(path("pesit.json"), []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	for _, name := range []string{"a", "b"} {
		if err = secure.DevCertificateValid(path(name+".crt"), path(name+".key"), now.Add(-time.Minute), now.Add(24*time.Hour)); err != nil {
			t.Fatal(err)
		}
	}
	place := func(cert, key string) {
		t.Helper()
		for from, to := range map[string]string{cert: "tls.crt", key: "tls.key"} {
			raw, err := os.ReadFile(path(from))
			if err != nil || os.WriteFile(path(to), raw, 0o600) != nil {
				t.Fatal("place", from, err)
			}
		}
	}
	place("a.crt", "a.key")
	logFile, err := os.Create(path("pesit.log"))
	if err != nil {
		t.Fatal(err)
	}
	defer logFile.Close()
	daemon := exec.Command(binary, "serve-pesit", "--tenant", scope.Tenant, "--partner", scope.Partner, "--dsn-file", runtimeRef, "--token-file", path("writer.token"),
		"--storage", path("custody"), "--request-file", path("pesit.json"), "--cert", path("tls.crt"), "--key", path("tls.key"), "--listen", "127.0.0.1:0")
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
		t.Fatalf("serve-pesit did not report its listener: %q", lines.Text())
	}
	address := strings.Fields(lines.Text())[5]
	// verifies runs one TLS 1.3 handshake that must verify against ca.
	verifies := func(ca string) bool {
		c := exec.CommandContext(ctx, "openssl", "s_client", "-connect", address, "-tls1_3", "-CAfile", path(ca), "-verify_return_error", "-brief")
		c.Stdin = strings.NewReader("")
		return c.Run() == nil
	}
	logged := func(event string) int {
		raw, _ := os.ReadFile(path("pesit.log"))
		return strings.Count(string(raw), `"event":"`+event+`"`)
	}
	if !verifies("a.crt") || verifies("b.crt") {
		t.Fatal("before the renewal the listener must present the first certificate")
	}
	place("b.crt", "b.key")
	daemon.Process.Signal(syscall.SIGHUP)
	for deadline := time.Now().Add(10 * time.Second); logged("tls_reloaded") < 1; time.Sleep(50 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("serve-pesit did not reload")
		}
	}
	if !verifies("b.crt") || verifies("a.crt") {
		t.Fatal("after the renewal the listener must present the new certificate")
	}
	place("a.crt", "b.key")
	daemon.Process.Signal(syscall.SIGHUP)
	for deadline := time.Now().Add(10 * time.Second); logged("tls_reload_refused") < 1; time.Sleep(50 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("a mismatched pair was not refused")
		}
	}
	if !verifies("b.crt") {
		t.Fatal("a refused reload changed the certificate")
	}
}

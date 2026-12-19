//go:build integration && (linux || darwin)

package main

import (
	"context"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
)

// TestStockOpenSSHLearnsAnnouncedHostKeysBeforeTheRotation: a host key
// rotation without a "host key changed" stop. freightctl serves its current
// Ed25519 key and announces the next Ed25519 and RSA keys, both made by
// stock ssh-keygen. Stock sftp with UpdateHostKeys=yes signs in, asks the
// server to prove it holds them, and writes them to its known_hosts. The
// server then restarts on the same address with the next key. The client
// that learned connects with strict host key checking, by Ed25519 and by
// RSA; a client that never asked to learn is stopped, as every client
// would have been without the announcement.
func TestStockOpenSSHLearnsAnnouncedHostKeysBeforeTheRotation(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Minute)
	defer cancel()
	adminRef, runtimeRef := os.Getenv("FREIGHTCTL_TEST_ADMIN_FILE"), os.Getenv("FREIGHTCTL_TEST_RUNTIME_FILE")
	if adminRef == "" || runtimeRef == "" {
		t.Fatal("task-owned PostgreSQL is required")
	}
	for _, tool := range []string{"ssh-keygen", "sftp"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Fatalf("%s is required", tool)
		}
	}
	dir, err := os.MkdirTemp("", "fc-rotate-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	os.Chmod(dir, 0o700)
	path := func(name string) string { return filepath.Join(dir, name) }
	root, _ := filepath.Abs("../..")
	binary := path("freightctl")
	build := exec.CommandContext(ctx, "sh", "scripts/go.sh", "build", "-o", binary, "./cmd/freightctl")
	build.Dir = root
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v %s", err, out)
	}
	run := func(name string, args ...string) []byte {
		t.Helper()
		out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
		if err != nil {
			t.Fatalf("%s %s: %v %s", name, args[0], err, out)
		}
		return out
	}
	scope := store.Scope{Tenant: secure.NewID(), Partner: secure.NewID()}
	if err := secure.WriteToken(path("partner.token")); err != nil {
		t.Fatal(err)
	}
	if err := store.Provision(ctx, adminRef, scope.Tenant, scope.Partner, path("partner.token")); err != nil {
		t.Fatal(err)
	}
	tok, _ := secure.ReadSecret(path("partner.token"), 64)
	scope.TokenHash = secure.Digest(tok.Bytes)
	tok.Close()

	// Today's host key from freightctl; the next ones from stock ssh-keygen.
	run(binary, "ssh-host-keygen", "--ssh-host-key-file", path("host"))
	run("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", path("next"))
	run("ssh-keygen", "-q", "-t", "rsa", "-b", "3072", "-N", "", "-f", path("next-rsa"))
	run("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", path("client"))
	run(binary, "ssh-key-enroll", "--tenant", scope.Tenant, "--partner", scope.Partner, "--admin-dsn-file", adminRef, "--token-file", path("partner.token"),
		"--ssh-public-file", path("client.pub"))
	keyOf := func(name string) string {
		raw, _ := os.ReadFile(path(name + ".pub"))
		f := strings.Fields(string(raw))
		if len(f) < 2 {
			t.Fatal("no public key in", name)
		}
		return f[1]
	}
	fingerprintOf := func(name string) string {
		f := strings.Fields(string(run("ssh-keygen", "-lf", path(name+".pub"))))
		if len(f) < 2 {
			t.Fatal("no fingerprint for", name)
		}
		return f[1]
	}

	// One address for both servers: partners pin host keys per address.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	listen := ln.Addr().String()
	ln.Close()
	_, port, _ := strings.Cut(listen, ":")
	serve := func(label string, keys ...string) func() {
		t.Helper()
		daemon := exec.Command(binary, append([]string{"serve-sftp", "--dsn-file", runtimeRef, "--storage", path("custody"), "--listen", listen,
			"--max-file-bytes", "1048576", "--max-stored-bytes", "67108864"}, keys...)...)
		log, _ := os.Create(path(label + ".log"))
		daemon.Stdout, daemon.Stderr = log, log
		if err := daemon.Start(); err != nil {
			t.Fatal(err)
		}
		stopped := false
		stop := func() {
			if !stopped {
				stopped = true
				daemon.Process.Signal(syscall.SIGTERM)
				daemon.Wait()
			}
		}
		t.Cleanup(stop)
		for i := 0; ; i++ {
			if c, err := net.Dial("tcp", listen); err == nil {
				c.Close()
				return stop
			}
			if i > 100 {
				out, _ := os.ReadFile(path(label + ".log"))
				t.Fatalf("serve-sftp %s did not listen: %s", label, out)
			}
			time.Sleep(100 * time.Millisecond)
		}
	}
	user := scope.Tenant + "." + scope.Partner + "." + actorOf(t, ctx, runtimeRef, scope) + "@127.0.0.1"
	os.WriteFile(path("batch"), []byte("pwd\n"), 0o600)
	sftp := func(knownHosts string, options ...string) ([]byte, error) {
		args := []string{"-F", "/dev/null", "-b", path("batch"), "-i", path("client"), "-P", port, "-o", "UserKnownHostsFile=" + path(knownHosts),
			"-o", "StrictHostKeyChecking=yes", "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes"}
		for _, option := range options {
			args = append(args, "-o", option)
		}
		return exec.CommandContext(ctx, "sftp", append(args, user)...).CombinedOutput()
	}
	known := func(knownHosts string) string {
		out, _ := exec.CommandContext(ctx, "ssh-keygen", "-F", "[127.0.0.1]:"+port, "-f", path(knownHosts)).Output()
		return string(out)
	}

	// Before: today's key served, the next two announced, by fingerprint.
	stop := serve("announcing", "--ssh-host-key-file", path("host"), "--ssh-announce-host-key-file", path("next"), "--ssh-announce-host-key-file", path("next-rsa"))
	for deadline, want := time.Now().Add(5*time.Second), []string{
		"freightctl SFTP host key ssh-ed25519 " + fingerprintOf("host"),
		"freightctl SFTP announced host key ssh-ed25519 " + fingerprintOf("next"),
		"freightctl SFTP announced host key ssh-rsa " + fingerprintOf("next-rsa"),
	}; ; time.Sleep(50 * time.Millisecond) {
		shown, _ := os.ReadFile(path("announcing.log"))
		missing := ""
		for _, line := range want {
			if !strings.Contains(string(shown), line) {
				missing = line
			}
		}
		if missing == "" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("serve-sftp did not name %q: %s", missing, shown)
		}
	}
	pin := []byte("[127.0.0.1]:" + port + " ssh-ed25519 " + keyOf("host") + "\n")
	os.WriteFile(path("known_hosts_learning"), pin, 0o600)
	os.WriteFile(path("known_hosts_unaware"), pin, 0o600)
	if out, err := sftp("known_hosts_learning", "UpdateHostKeys=yes"); err != nil {
		t.Fatalf("stock sftp learning the announced keys: %v %s", err, out)
	}
	learned := known("known_hosts_learning")
	for _, name := range []string{"host", "next", "next-rsa"} {
		if !strings.Contains(learned, keyOf(name)) {
			t.Fatalf("stock sftp did not keep or learn the %s key: %s", name, learned)
		}
	}
	if out, err := sftp("known_hosts_unaware"); err != nil {
		t.Fatalf("stock sftp without UpdateHostKeys: %v %s", err, out)
	}
	if unaware := known("known_hosts_unaware"); strings.Contains(unaware, keyOf("next")) || strings.Contains(unaware, keyOf("next-rsa")) {
		t.Fatalf("a client that did not ask learned the announced keys: %s", unaware)
	}
	stop()

	// After: the next Ed25519 key is the host key, the RSA key served beside
	// it, and today's key retired.
	serve("rotated", "--ssh-host-key-file", path("next"), "--ssh-transition-host-key-file", path("next-rsa"))
	if out, err := sftp("known_hosts_learning"); err != nil {
		t.Fatalf("the client that learned the next key was stopped: %v %s", err, out)
	}
	if out, err := sftp("known_hosts_learning", "HostKeyAlgorithms=rsa-sha2-512"); err != nil {
		t.Fatalf("the client that learned the RSA key was stopped asking for RSA: %v %s", err, out)
	}
	if out, err := sftp("known_hosts_unaware"); err == nil || !strings.Contains(string(out), "Host key verification failed") {
		t.Fatalf("a client that never learned the next key was let in after the rotation: %v %s", err, out)
	}
}

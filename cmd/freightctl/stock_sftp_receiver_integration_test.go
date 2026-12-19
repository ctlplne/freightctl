//go:build integration && (linux || darwin)

package main

import (
	"bytes"
	"context"
	"fmt"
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
)

// stockSFTPReceiver is a task-owned stock OpenSSH daemon on loopback: like
// a partner's own SFTP server, it accepts only the public keys a test
// authorizes and keeps what arrives in its own inbox. It runs as the
// current unprivileged account with StrictModes on, logs each accepted key
// by fingerprint, and is stopped through its own process group only, never
// a system or another task's daemon.
type stockSFTPReceiver struct {
	address, user, inbox, hostPublic, log string
}

func stockReceiverCommand(t *testing.T, ctx context.Context, name string, args ...string) []byte {
	t.Helper()
	output, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
	if err != nil {
		t.Fatalf("stock receiver command %s failed; output_sha256=%s", filepath.Base(name), secure.Digest(output))
	}
	return output
}

func startStockSFTPReceiver(t *testing.T, ctx context.Context, authorized ...string) *stockSFTPReceiver {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Fatal("stock receiver qualification requires an unprivileged account")
	}
	// authorized_keys stays beneath the private workspace rather than a
	// world-writable temporary ancestor, so StrictModes can stay on.
	base, err := filepath.Abs(filepath.Join("..", "..", ".private"))
	if err != nil {
		t.Fatal(err)
	}
	dir, err := os.MkdirTemp(base, "freightctl-stock-sftp-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if !t.Failed() {
			if err := os.RemoveAll(dir); err != nil {
				t.Error(err)
			}
		}
	})
	r := &stockSFTPReceiver{inbox: filepath.Join(dir, "inbox"), log: filepath.Join(dir, "receiver.log")}
	if err = os.Mkdir(r.inbox, 0o700); err != nil {
		t.Fatal(err)
	}
	host := filepath.Join(dir, "host")
	stockReceiverCommand(t, ctx, "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", host)
	r.hostPublic = host + ".pub"
	var keys bytes.Buffer
	for _, path := range authorized {
		public, err := os.ReadFile(path)
		if err != nil || bytes.Count(bytes.TrimSpace(public), []byte("\n")) != 0 {
			t.Fatal("one authorized public key per file", err)
		}
		keys.WriteString("restrict ")
		keys.Write(bytes.TrimSpace(public))
		keys.WriteString("\n")
	}
	authorizedFile := filepath.Join(dir, "authorized_keys")
	if err = os.WriteFile(authorizedFile, keys.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	r.user = strings.TrimSpace(string(stockReceiverCommand(t, ctx, "id", "-un")))
	if r.user == "" || strings.ContainsAny(r.user, " \t\r\n\"\\") {
		t.Fatal("unsupported stock receiver account name")
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	r.address = listener.Addr().String()
	_, port, err := net.SplitHostPort(r.address)
	listener.Close()
	if err != nil {
		t.Fatal(err)
	}
	config := fmt.Sprintf(`Port %s
ListenAddress 127.0.0.1
HostKey %s
PidFile %s
AuthorizedKeysFile %s
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
UsePAM no
PermitRootLogin no
AllowUsers %s
StrictModes yes
PermitTTY no
AllowAgentForwarding no
AllowTcpForwarding no
X11Forwarding no
PermitTunnel no
MaxSessions 1
MaxStartups 2
LoginGraceTime 5
Subsystem sftp internal-sftp
ForceCommand internal-sftp -d %s
LogLevel VERBOSE
`, port, strconv.Quote(host), strconv.Quote(filepath.Join(dir, "receiver.pid")), strconv.Quote(authorizedFile), r.user, strconv.Quote(r.inbox))
	configPath := filepath.Join(dir, "sshd_config")
	if err = os.WriteFile(configPath, []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	stockReceiverCommand(t, ctx, "/usr/sbin/sshd", "-t", "-f", configPath)
	log, err := os.OpenFile(r.log, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	command := exec.Command("/usr/sbin/sshd", "-D", "-e", "-f", configPath)
	command.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	command.Stdout, command.Stderr = log, log
	if err = command.Start(); err != nil {
		log.Close()
		t.Fatal("cannot start the task-owned stock receiver")
	}
	done := make(chan error, 1)
	go func() { done <- command.Wait() }()
	t.Cleanup(func() {
		_ = syscall.Kill(-command.Process.Pid, syscall.SIGTERM)
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			_ = syscall.Kill(-command.Process.Pid, syscall.SIGKILL)
			<-done
		}
		log.Close()
	})
	for i := 0; ; i++ {
		select {
		case err := <-done:
			done <- err
			t.Fatal("the task-owned stock receiver exited before it was ready")
		default:
		}
		if c, err := net.DialTimeout("tcp", r.address, 50*time.Millisecond); err == nil {
			c.Close()
			return r
		}
		if i == 100 {
			t.Fatal("the task-owned stock receiver was not ready in time")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// acceptedKeys lists the SHA-256 fingerprints sshd logged as accepted, one
// per session, in order.
func (r *stockSFTPReceiver) acceptedKeys(t *testing.T) []string {
	t.Helper()
	data, err := os.ReadFile(r.log)
	if err != nil {
		t.Fatal(err)
	}
	var keys []string
	for _, line := range strings.Split(string(data), "\n") {
		if i := strings.Index(line, "Accepted publickey for "); i >= 0 {
			if j := strings.Index(line, "SHA256:"); j > i {
				keys = append(keys, strings.Fields(line[j:])[0])
			}
		}
	}
	return keys
}

// fingerprint is a public key file's SHA-256 fingerprint as ssh-keygen
// prints it.
func fingerprint(t *testing.T, ctx context.Context, public string) string {
	t.Helper()
	fields := strings.Fields(string(stockReceiverCommand(t, ctx, "ssh-keygen", "-l", "-E", "sha256", "-f", public)))
	if len(fields) < 2 || !strings.HasPrefix(fields[1], "SHA256:") {
		t.Fatal("ssh-keygen printed no fingerprint")
	}
	return fields[1]
}

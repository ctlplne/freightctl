//go:build integration

package main

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
)

// agentFixture is the real-process setting for remote agent journeys: the
// freightctl binary built from this tree, a provisioned tenant whose first
// account is the manager, freightctl serve over HTTPS with a development
// certificate, and an "agent host" directory that never receives a
// database reference.
type agentFixture struct {
	t                    *testing.T
	ctx                  context.Context
	server, host, binary string
	manager, runtimeRef  string
	scope                store.Scope
	cert, ca             string
	address, origin      string
	daemon               *exec.Cmd
	daemonLog            *os.File
	serveArgs            []string
}

func newAgentFixture(t *testing.T, ctx context.Context, serveArgs ...string) *agentFixture {
	t.Helper()
	adminRef, runtimeRef := os.Getenv("FREIGHTCTL_TEST_ADMIN_FILE"), os.Getenv("FREIGHTCTL_TEST_RUNTIME_FILE")
	if adminRef == "" || runtimeRef == "" {
		t.Fatal("real PostgreSQL references required")
	}
	work := t.TempDir()
	fx := &agentFixture{t: t, ctx: ctx, server: filepath.Join(work, "server"), host: filepath.Join(work, "agent-host"), binary: filepath.Join(work, "freightctl"),
		runtimeRef: runtimeRef, scope: store.Scope{Tenant: secure.NewID(), Partner: secure.NewID()}, serveArgs: serveArgs}
	for _, d := range []string{fx.server, fx.host} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	root, _ := filepath.Abs("../..")
	build := exec.CommandContext(ctx, "sh", "scripts/go.sh", "build", "-o", fx.binary, "./cmd/freightctl")
	build.Dir = root
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v %s", err, out)
	}
	fx.manager = filepath.Join(fx.server, "manager.token")
	if err := secure.WriteToken(fx.manager); err != nil {
		t.Fatal(err)
	}
	if err := store.Provision(ctx, adminRef, fx.scope.Tenant, fx.scope.Partner, fx.manager); err != nil {
		t.Fatal(err)
	}
	fx.cert = filepath.Join(fx.server, "tls.crt")
	if err := secure.DevCertificate(fx.cert, filepath.Join(fx.server, "tls.key")); err != nil {
		t.Fatal(err)
	}
	// The agent host's operator receives the server's public certificate.
	fx.ca = filepath.Join(fx.host, "server-ca.pem")
	if pem, err := os.ReadFile(fx.cert); err != nil || os.WriteFile(fx.ca, pem, 0o600) != nil {
		t.Fatal("copy CA", err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	fx.address = listener.Addr().String()
	listener.Close()
	fx.origin = "https://" + fx.address
	t.Cleanup(func() {
		if fx.daemon != nil {
			fx.daemon.Process.Kill()
			fx.daemon.Wait()
			fx.daemonLog.Close()
		}
	})
	fx.startServer()
	return fx
}

// cli runs a manager command against PostgreSQL.
func (fx *agentFixture) cli(name string, extra ...string) ([]byte, error) {
	fx.t.Helper()
	c := exec.CommandContext(fx.ctx, fx.binary, append([]string{name, "--dsn-file", fx.runtimeRef, "--token-file", fx.manager, "--tenant", fx.scope.Tenant, "--partner", fx.scope.Partner}, extra...)...)
	var stderr bytes.Buffer
	c.Stderr = &stderr
	out, err := c.Output()
	if err != nil {
		return out, fmt.Errorf("%s: %v: %s", name, err, stderr.Bytes())
	}
	return out, nil
}

// hostRun runs a command on the agent host.
func (fx *agentFixture) hostRun(name string, extra ...string) ([]byte, []byte, error) {
	fx.t.Helper()
	c := exec.CommandContext(fx.ctx, fx.binary, append([]string{name}, extra...)...)
	c.Dir = fx.host
	var stderr bytes.Buffer
	c.Stderr = &stderr
	out, err := c.Output()
	return out, stderr.Bytes(), err
}

func (fx *agentFixture) startServer() {
	fx.t.Helper()
	var err error
	if fx.daemonLog, err = os.CreateTemp(fx.server, "serve-*.log"); err != nil {
		fx.t.Fatal(err)
	}
	args := append([]string{"serve", "--dsn-file", fx.runtimeRef, "--storage", filepath.Join(fx.server, "custody"), "--listen", fx.address,
		"--cert", fx.cert, "--key", filepath.Join(fx.server, "tls.key")}, fx.serveArgs...)
	fx.daemon = exec.CommandContext(fx.ctx, fx.binary, args...)
	fx.daemon.Stdout, fx.daemon.Stderr = fx.daemonLog, fx.daemonLog
	if err = fx.daemon.Start(); err != nil {
		fx.t.Fatal(err)
	}
	for deadline := time.Now().Add(15 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		if c, err := net.Dial("tcp", fx.address); err == nil {
			c.Close()
			return
		}
		if time.Now().After(deadline) {
			fx.t.Fatal("serve did not listen")
		}
	}
}

func (fx *agentFixture) stopServer() {
	fx.t.Helper()
	fx.daemon.Process.Signal(os.Interrupt)
	fx.daemon.Wait()
	fx.daemonLog.Close()
	fx.daemon = nil
}

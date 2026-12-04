//go:build integration

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
)

// TestRemoteAgentEnrollsChecksInRotatesAndStopsOnRevocation runs only real
// processes: freightctl serve over HTTPS with PostgreSQL, the manager CLI,
// and on the "agent host" (a separate directory that never sees a database
// reference) agent-enroll and a long-running freightctl agent. The agent
// checks in, keeps running while the server is down, is rotated to the
// credential it proposed without stopping, and stops when revoked.
func TestRemoteAgentEnrollsChecksInRotatesAndStopsOnRevocation(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	adminRef, runtimeRef := os.Getenv("FREIGHTCTL_TEST_ADMIN_FILE"), os.Getenv("FREIGHTCTL_TEST_RUNTIME_FILE")
	if adminRef == "" || runtimeRef == "" {
		t.Fatal("real PostgreSQL references required")
	}
	work := t.TempDir()
	server, host := filepath.Join(work, "server"), filepath.Join(work, "agent-host")
	for _, d := range []string{server, host} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	root, _ := filepath.Abs("../..")
	binary := filepath.Join(work, "freightctl")
	build := exec.CommandContext(ctx, "sh", "scripts/go.sh", "build", "-o", binary, "./cmd/freightctl")
	build.Dir = root
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v %s", err, out)
	}
	scope := store.Scope{Tenant: secure.NewID(), Partner: secure.NewID()}
	manager := filepath.Join(server, "manager.token")
	if err := secure.WriteToken(manager); err != nil {
		t.Fatal(err)
	}
	if err := store.Provision(ctx, adminRef, scope.Tenant, scope.Partner, manager); err != nil {
		t.Fatal(err)
	}
	cert, key := filepath.Join(server, "tls.crt"), filepath.Join(server, "tls.key")
	if err := secure.DevCertificate(cert, key); err != nil {
		t.Fatal(err)
	}
	// The agent host's operator receives the server's public certificate.
	ca := filepath.Join(host, "server-ca.pem")
	if pem, err := os.ReadFile(cert); err != nil || os.WriteFile(ca, pem, 0o600) != nil {
		t.Fatal("copy CA", err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	listener.Close()
	origin := "https://" + address

	cli := func(name string, extra ...string) ([]byte, error) {
		t.Helper()
		c := exec.CommandContext(ctx, binary, append([]string{name, "--dsn-file", runtimeRef, "--token-file", manager, "--tenant", scope.Tenant, "--partner", scope.Partner}, extra...)...)
		var stderr bytes.Buffer
		c.Stderr = &stderr
		out, err := c.Output()
		if err != nil {
			return out, fmt.Errorf("%s: %v: %s", name, err, stderr.Bytes())
		}
		return out, nil
	}
	hostRun := func(name string, extra ...string) ([]byte, []byte, error) {
		t.Helper()
		c := exec.CommandContext(ctx, binary, append([]string{name}, extra...)...)
		c.Dir = host
		var stderr bytes.Buffer
		c.Stderr = &stderr
		out, err := c.Output()
		return out, stderr.Bytes(), err
	}

	var daemon *exec.Cmd
	var daemonLog *os.File
	startServer := func() {
		t.Helper()
		var err error
		if daemonLog, err = os.CreateTemp(server, "serve-*.log"); err != nil {
			t.Fatal(err)
		}
		daemon = exec.CommandContext(ctx, binary, "serve", "--dsn-file", runtimeRef, "--storage", filepath.Join(server, "custody"), "--listen", address, "--cert", cert, "--key", key)
		daemon.Stdout, daemon.Stderr = daemonLog, daemonLog
		if err = daemon.Start(); err != nil {
			t.Fatal(err)
		}
		for deadline := time.Now().Add(15 * time.Second); ; time.Sleep(50 * time.Millisecond) {
			if c, err := net.Dial("tcp", address); err == nil {
				c.Close()
				return
			}
			if time.Now().After(deadline) {
				t.Fatal("serve did not listen")
			}
		}
	}
	stopServer := func() {
		t.Helper()
		daemon.Process.Signal(os.Interrupt)
		daemon.Wait()
		daemonLog.Close()
		daemon = nil
	}
	t.Cleanup(func() {
		if daemon != nil {
			daemon.Process.Kill()
			daemon.Wait()
			daemonLog.Close()
		}
	})
	startServer()

	// 1. The manager issues a one-time enrollment; the code goes only to a
	// new protected file.
	request := filepath.Join(server, "enrollment-request.json")
	if err := os.WriteFile(request, []byte(`{"label":"Branch 7 server","namespace_root":"/","permissions":["list","read","write"],"max_jobs":2,"lifetime_seconds":900}`), 0o600); err != nil {
		t.Fatal(err)
	}
	enrollment := filepath.Join(server, "branch7.enrollment")
	out, err := cli("agent-enrollment-create", "--request-file", request, "--idempotency-key", "enroll-branch7", "--output", enrollment)
	if err != nil {
		t.Fatal(err)
	}
	var issued struct {
		Enrollment store.AgentEnrollment `json:"enrollment"`
		Replayed   bool                  `json:"replayed"`
	}
	if json.Unmarshal(out, &issued) != nil || issued.Replayed || issued.Enrollment.State != "pending" {
		t.Fatalf("enrollment: %s", out)
	}
	var file agentEnrollmentFile
	saved, err := os.ReadFile(enrollment)
	if err != nil || json.Unmarshal(saved, &file) != nil || len(file.Code) != 64 || file.AgentID != issued.Enrollment.AgentID {
		t.Fatalf("enrollment file: %v", err)
	}
	if bytes.Contains(out, []byte(file.Code)) {
		t.Fatal("the enrollment code reached stdout")
	}
	if info, err := os.Stat(enrollment); err != nil || info.Mode().Perm()&0o277 != 0 {
		t.Fatal("enrollment file is not private and read-only", err)
	}
	if _, err := os.Lstat(enrollment + ".pending"); !os.IsNotExist(err) {
		t.Fatal("staged code left behind")
	}
	handed := filepath.Join(host, "branch7.enrollment")
	if err := os.WriteFile(handed, saved, 0o600); err != nil {
		t.Fatal(err)
	}

	// 2. On the agent host: enroll over HTTPS. The credential is made there.
	state := filepath.Join(host, "state")
	out, stderr, err := hostRun("agent-enroll", "--server", origin, "--ca-file", ca, "--enrollment-file", handed, "--state-dir", state)
	if err != nil {
		t.Fatal(err, string(stderr))
	}
	credential, err := os.ReadFile(filepath.Join(state, "credential"))
	if err != nil || len(credential) != 64 || bytes.Contains(out, credential) || !bytes.Contains(out, []byte(file.AgentID)) {
		t.Fatalf("enroll: %s %v", out, err)
	}
	for _, name := range []string{"", "credential", "agent.json", "ca.pem"} {
		if info, err := os.Stat(filepath.Join(state, name)); err != nil || info.Mode().Perm()&0o077 != 0 {
			t.Fatal("agent state is readable by others", name, err)
		}
	}
	if _, stderr, err = hostRun("agent-enroll", "--server", origin, "--ca-file", ca, "--enrollment-file", handed, "--state-dir", filepath.Join(host, "copy")); err == nil || !strings.Contains(string(stderr), "agent_enrollment_used") {
		t.Fatal("the code enrolled a second agent", string(stderr))
	}

	// 3. The agent runs and checks in every 5 seconds.
	agentLog, err := os.Create(filepath.Join(host, "agent.log"))
	if err != nil {
		t.Fatal(err)
	}
	defer agentLog.Close()
	agent := exec.CommandContext(ctx, binary, "agent", "--state-dir", state, "--interval", "5s")
	agent.Dir, agent.Stderr = host, agentLog
	if err = agent.Start(); err != nil {
		t.Fatal(err)
	}
	exited := make(chan error, 1)
	go func() { exited <- agent.Wait() }()
	t.Cleanup(func() {
		if agent.ProcessState == nil {
			agent.Process.Kill()
			<-exited
		}
	})
	status := func() store.Agent {
		t.Helper()
		out, err := cli("agent-status", "--agent-id", file.AgentID)
		if err != nil {
			t.Fatal(err)
		}
		var a store.Agent
		if json.Unmarshal(out, &a) != nil {
			t.Fatalf("status: %s", out)
		}
		return a
	}
	await := func(what string, ok func(store.Agent) bool) store.Agent {
		t.Helper()
		for deadline := time.Now().Add(40 * time.Second); ; time.Sleep(500 * time.Millisecond) {
			if a := status(); ok(a) {
				return a
			}
			if time.Now().After(deadline) {
				log, _ := os.ReadFile(agentLog.Name())
				t.Fatalf("%s: %+v\n%s", what, status(), log)
			}
		}
	}
	first := await("first check-in", func(a store.Agent) bool {
		return a.Health == "online" && a.Presence != nil && a.Presence.NextCredentialHash != ""
	})
	if first.Presence.Platform == "" || first.Presence.IntervalSeconds != 5 || first.Label != "Branch 7 server" || first.MaxJobs != 2 {
		t.Fatalf("presence: %+v", first.Presence)
	}
	t.Logf("agent online: sequence %d, platform %s, version %s", first.Presence.Sequence, first.Presence.Platform, first.Presence.Version)

	// 4. The server goes away for longer than one interval; the agent keeps
	// running and reports the failure once the server is back.
	stopServer()
	time.Sleep(7 * time.Second)
	startServer()
	back := await("check-in after outage", func(a store.Agent) bool {
		return a.Presence.Sequence > first.Presence.Sequence && a.Presence.LastError != ""
	})
	t.Logf("after outage: last_error %q", back.Presence.LastError)
	if agent.ProcessState != nil {
		t.Fatal("agent stopped during the outage")
	}

	// 5. Rotation to the agent's own proposal, while it runs.
	proposed := back.Presence.NextCredentialHash
	next, err := os.ReadFile(filepath.Join(state, "credential.next"))
	if err != nil || secure.Digest(next) != proposed {
		t.Fatal("the proposal is not the agent's next credential", err)
	}
	if out, err = cli("agent-rotate", "--agent-id", file.AgentID, "--idempotency-key", "rotate-branch7"); err != nil {
		t.Fatal(err)
	}
	rotated := await("check-in with the rotated credential", func(a store.Agent) bool {
		return a.AccountRevision == 2 && a.Health == "online" && a.Presence.NextCredentialHash != "" && a.Presence.NextCredentialHash != proposed
	})
	now, err := os.ReadFile(filepath.Join(state, "credential"))
	if err != nil || !bytes.Equal(now, next) {
		t.Fatal("the agent did not promote its proposed credential", err)
	}
	pem, _ := os.ReadFile(cert)
	trust, err := secure.TLSConfigWithRoots(pem)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: trust}}
	self := func(bearer []byte) int {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, origin+"/v1/tenants/"+scope.Tenant+"/partners/"+scope.Partner+"/agents/self", nil)
		req.Header.Set("Authorization", "Bearer "+string(bearer))
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		return resp.StatusCode
	}
	if self(credential) != 401 || self(now) != 200 {
		t.Fatal("rotation did not replace the credential")
	}
	logged, _ := os.ReadFile(agentLog.Name())
	if !bytes.Contains(logged, []byte("credential rotated")) || bytes.Contains(logged, credential) || bytes.Contains(logged, now) {
		t.Fatalf("agent log: %s", logged)
	}
	t.Logf("rotated: account revision %d, sequence %d", rotated.AccountRevision, rotated.Presence.Sequence)

	// 6. Revocation: the agent's next check-in is refused and it stops.
	if out, err = cli("agent-revoke", "--agent-id", file.AgentID, "--idempotency-key", "revoke-branch7"); err != nil {
		t.Fatal(err)
	}
	select {
	case err = <-exited:
		if err == nil {
			t.Fatal("a revoked agent exited successfully")
		}
	case <-time.After(20 * time.Second):
		t.Fatal("a revoked agent kept running")
	}
	logged, _ = os.ReadFile(agentLog.Name())
	if !bytes.Contains(logged, []byte("revoked or rotated elsewhere")) {
		t.Fatalf("agent log: %s", logged)
	}
	out, err = cli("agent-list", "--agent-limit", "10")
	if err != nil || !strings.Contains(string(out), `"state":"revoked"`) {
		t.Fatalf("list: %s %v", out, err)
	}
	t.Logf("agent stopped after revocation; list: %s", strings.TrimSpace(string(out)))
}

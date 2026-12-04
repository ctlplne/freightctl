//go:build integration && systemdpeer

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
)

// TestRemoteAgentRunsUnderSystemd runs the unit written by `freightctl
// agent-service` under stock systemd 257 as PID 1 in a task-owned container
// (the agent host), with the real Linux freightctl serving over HTTPS on
// real PostgreSQL in the same container. The agent is enrolled as its own
// system account, which seeds release 0 behind <state-dir>/current. Under
// the unit's sandbox it collects a folder; it installs signed release 2 and
// exits 75, and systemd starts the new `current`; a SIGKILL is restarted;
// after revocation it exits 78 and systemd leaves it stopped.
func TestRemoteAgentRunsUnderSystemd(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Minute)
	defer cancel()
	adminRef, runtimeRef := os.Getenv("FREIGHTCTL_TEST_ADMIN_FILE"), os.Getenv("FREIGHTCTL_TEST_RUNTIME_FILE")
	if adminRef == "" || runtimeRef == "" {
		t.Fatal("task-owned PostgreSQL is required")
	}
	image := os.Getenv("FREIGHTCTL_SYSTEMD_HOST_IMAGE")
	if image == "" {
		image = "freightctl-systemd-host:257.13"
	}
	database := os.Getenv("FREIGHTCTL_TEST_PG_CONTAINER")
	if database == "" {
		database = "freightctl-postgres-v1"
	}
	for _, tool := range []string{"docker", "openssl"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Fatal(tool, "is required")
		}
	}
	dir := privateCLIDirectory(t)
	path := func(name string) string { return filepath.Join(dir, name) }
	docker := func(args ...string) (string, error) {
		out, err := exec.CommandContext(ctx, "docker", args...).CombinedOutput()
		return strings.TrimSpace(string(out)), err
	}
	must := func(args ...string) string {
		t.Helper()
		out, err := docker(args...)
		if err != nil {
			t.Fatalf("docker %s: %v %s", strings.Join(args, " "), err, out)
		}
		return out
	}
	host := "freightctl-systemd-" + strings.ReplaceAll(secure.NewID(), "-", "")[:12]
	t.Cleanup(func() { exec.Command("docker", "rm", "-f", host).Run() })
	in := func(args ...string) string { t.Helper(); return must(append([]string{"exec", host}, args...)...) }
	failed := true
	defer func() {
		if failed {
			out, _ := docker("exec", host, "journalctl", "-u", "freightctl-agent", "--no-pager", "-n", "60", "-o", "cat")
			t.Log("agent journal:\n" + out)
			out, _ = docker("exec", host, "sh", "-c", "tail -n 30 /var/lib/freightctl-server/serve.log")
			t.Log("serve:\n" + out)
		}
	}()

	// The agent host: systemd as PID 1, privileged so it can build the
	// unit's sandbox, bounded in memory, CPU and processes. freightctl's
	// development listener is loopback-only, so this test reaches it with
	// the stock curl inside the container.
	must("run", "-d", "--name", host, "--privileged", "--cgroupns=private", "--tmpfs", "/run", "--tmpfs", "/run/lock",
		"--memory", "1g", "--cpus", "1", "--pids-limit", "512", image)
	for deadline := time.Now().Add(60 * time.Second); ; time.Sleep(500 * time.Millisecond) {
		if state, _ := docker("exec", host, "systemctl", "is-system-running"); state == "running" || state == "degraded" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("systemd did not finish booting")
		}
	}
	if failedUnits := in("systemctl", "--failed", "--no-legend", "--plain"); failedUnits != "" {
		t.Log("units failed at boot (container limits):", failedUnits)
	}
	systemdVersion := strings.SplitN(in("systemctl", "--version"), "\n", 2)[0]
	pgAddress := must("inspect", "-f", "{{.NetworkSettings.Networks.bridge.IPAddress}}", database)

	// Real binaries: release 1 and 2 for the container, and the manager's
	// CLI for this machine.
	arch := must("version", "-f", "{{.Server.Arch}}")
	if arch != "amd64" && arch != "arm64" {
		t.Fatal("unsupported Docker server architecture", arch)
	}
	root, _ := filepath.Abs("../..")
	build := func(out string, env []string, version string) {
		t.Helper()
		c := exec.CommandContext(ctx, "sh", "scripts/go.sh", "build", "-trimpath", "-buildvcs=false", "-ldflags", "-X main.agentVersion="+version, "-o", out, "./cmd/freightctl")
		c.Dir, c.Env = root, append(os.Environ(), env...)
		if o, err := c.CombinedOutput(); err != nil {
			t.Fatal("build", version, err, string(o))
		}
	}
	linux := []string{"GOOS=linux", "GOARCH=" + arch, "CGO_ENABLED=0"}
	build(path("freightctl-1"), linux, "release-1")
	build(path("freightctl-2"), linux, "release-2")
	build(path("freightctl-cli"), nil, "manager-cli")
	cliRun := func(args ...string) []byte {
		t.Helper()
		c := exec.CommandContext(ctx, path("freightctl-cli"), args...)
		c.Dir = dir
		var stderr bytes.Buffer
		c.Stderr = &stderr
		out, err := c.Output()
		if err != nil {
			t.Fatalf("%s: %v %s", args[0], err, stderr.Bytes())
		}
		return out
	}

	// Tenant, manager credential, runtime DSN for the container, TLS.
	manager := path("manager.token")
	if err := secure.WriteToken(manager); err != nil {
		t.Fatal(err)
	}
	scope := store.Scope{Tenant: secure.NewID(), Partner: secure.NewID()}
	if err := store.Provision(ctx, adminRef, scope.Tenant, scope.Partner, manager); err != nil {
		t.Fatal(err)
	}
	cli := func(args ...string) []byte {
		t.Helper()
		return cliRun(append([]string{args[0], "--dsn-file", runtimeRef, "--token-file", manager, "--tenant", scope.Tenant, "--partner", scope.Partner}, args[1:]...)...)
	}
	dsn, err := secure.ReadSecret(runtimeRef, 4096)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := url.Parse(string(dsn.Bytes))
	dsn.Close()
	if err != nil {
		t.Fatal("runtime DSN does not parse")
	}
	parsed.Host = pgAddress + ":5432"
	writeProtectedCLIReference(t, path("runtime.dsn"), []byte(parsed.String()))
	ssl := exec.CommandContext(ctx, "openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-noenc", "-days", "1",
		"-subj", "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1", "-keyout", "server.key", "-out", "server.pem")
	ssl.Dir = dir
	if out, err := ssl.CombinedOutput(); err != nil {
		t.Fatal("openssl", err, string(out))
	}
	for _, f := range []string{"server.key", "server.pem"} {
		if err := os.Chmod(path(f), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// The server: release 1 as its own account, custody in the container.
	in("install", "-d", "-m", "700", "-o", "freightctl-server", "/var/lib/freightctl-server", "/var/lib/freightctl-custody")
	must("cp", path("freightctl-1"), host+":/usr/local/bin/freightctl")
	in("chmod", "755", "/usr/local/bin/freightctl")
	for _, f := range []string{"runtime.dsn", "server.key", "server.pem"} {
		must("cp", path(f), host+":/var/lib/freightctl-server/"+f)
	}
	in("sh", "-c", "chown freightctl-server /var/lib/freightctl-server/* && chmod 600 /var/lib/freightctl-server/*")
	must("exec", "-d", "-u", "freightctl-server", host, "sh", "-c", "exec /usr/local/bin/freightctl serve --dsn-file /var/lib/freightctl-server/runtime.dsn "+
		"--storage /var/lib/freightctl-custody --listen 127.0.0.1:8443 --cert /var/lib/freightctl-server/server.pem --key /var/lib/freightctl-server/server.key > /var/lib/freightctl-server/serve.log 2>&1")
	token, err := secure.ReadSecret(manager, 64)
	if err != nil {
		t.Fatal(err)
	}
	writeProtectedCLIReference(t, path("auth.header"), []byte("Authorization: Bearer "+string(token.Bytes)+"\n"))
	token.Close()
	in("install", "-d", "-m", "700", "/var/lib/freightctl-client")
	for _, f := range []string{"auth.header", "server.pem"} {
		must("cp", path(f), host+":/var/lib/freightctl-client/"+f)
	}
	in("chmod", "600", "/var/lib/freightctl-client/auth.header", "/var/lib/freightctl-client/server.pem")
	prefix := "https://127.0.0.1:8443/v1/tenants/" + scope.Tenant + "/partners/" + scope.Partner
	// call runs the stock curl in the container; body is a literal or
	// "@file" inside the container.
	call := func(method, route, body string, headers ...string) (int, string) {
		t.Helper()
		args := []string{"exec", host, "curl", "--noproxy", "*", "--proto", "=https", "-sS", "--max-time", "120", "--cacert", "/var/lib/freightctl-client/server.pem",
			"-H", "@/var/lib/freightctl-client/auth.header", "-X", method, "-o", "/var/lib/freightctl-client/response", "-w", "%{http_code}"}
		for _, h := range headers {
			args = append(args, "-H", h)
		}
		if body != "" {
			args = append(args, "--data-binary", body)
		}
		out, err := docker(append(args, prefix+route)...)
		code, convErr := strconv.Atoi(out)
		if err != nil || convErr != nil {
			t.Fatalf("curl %s %s: %v %s", method, route, err, out)
		}
		response, _ := docker("exec", host, "cat", "/var/lib/freightctl-client/response")
		return code, response
	}
	for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(250 * time.Millisecond) {
		if out, err := docker("exec", host, "curl", "--noproxy", "*", "-sS", "--max-time", "5", "--cacert", "/var/lib/freightctl-client/server.pem",
			"-o", "/dev/null", "-w", "%{http_code}", "https://127.0.0.1:8443/healthz"); err == nil && out == "200" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("freightctl serve did not become healthy")
		}
	}
	for _, d := range []string{"/branch7", "/branch7/in", "/branch7/releases", "/branch7/releases/2"} {
		mode := map[bool]string{true: `,"mode":511`}[d == "/branch7/in"]
		if status, body := call("POST", "/namespace/commands", `{"operation":"mkdir","path":"`+d+`"`+mode+`}`, "Content-Type: application/json", "Idempotency-Key: mkdir"+strings.ReplaceAll(d, "/", "-")); status != 201 && status != 200 {
			t.Fatalf("mkdir %s: %d %s", d, status, body)
		}
	}
	put := func(remote, local string) {
		t.Helper()
		data, err := os.ReadFile(local)
		if err != nil {
			t.Fatal(err)
		}
		staged := "/var/lib/freightctl-client/" + filepath.Base(local)
		must("cp", local, host+":"+staged)
		if status, body := call("PUT", "/namespace/file?path="+url.QueryEscape(remote), "@"+staged, "Content-Type: application/octet-stream",
			"X-File-Size: "+strconv.Itoa(len(data)), "X-Content-SHA256: "+secure.Digest(data), "Idempotency-Key: put-"+secure.Digest([]byte(remote))[:32]); status != 201 {
			t.Fatalf("put %s: %d %s", remote, status, body)
		}
		in("rm", "-f", staged)
	}
	// The release builder signs release 2 for the container's platform.
	cliRun("agent-release-keygen", "--private-key", path("release.key"), "--public-key", path("release.pub"))
	cliRun("agent-release-sign", "--private-key", path("release.key"), "--binary", path("freightctl-2"), "--release", "2", "--version", "release-2",
		"--platform", "linux/"+arch, "--output", path("release-2.json"))
	put("/branch7/releases/2/release.json", path("release-2.json"))
	put("/branch7/releases/2/freightctl-2", path("freightctl-2"))

	// Enrollment: the manager issues it here; the agent host's operator
	// enrolls as the agent's own system account.
	writeProtectedCLIReference(t, path("enrollment-request.json"), []byte(`{"label":"Branch 7 server","namespace_root":"/branch7","permissions":["list","read","write"],"max_jobs":1,"lifetime_seconds":900}`))
	cli("agent-enrollment-create", "--request-file", path("enrollment-request.json"), "--idempotency-key", "enroll-branch7", "--output", path("branch7.enrollment"))
	var enrollment agentEnrollmentFile
	if saved, err := os.ReadFile(path("branch7.enrollment")); err != nil || json.Unmarshal(saved, &enrollment) != nil {
		t.Fatal("enrollment file", err)
	}
	in("install", "-d", "-m", "700", "-o", "freightctl-agent", "/var/lib/freightctl-agent-setup", "/var/lib/freightctl-agent", "/srv/outbox")
	for _, f := range []string{"branch7.enrollment", "release.pub", "server.pem"} {
		must("cp", path(f), host+":/var/lib/freightctl-agent-setup/"+f)
	}
	in("sh", "-c", "chown freightctl-agent /var/lib/freightctl-agent-setup/* && chmod 600 /var/lib/freightctl-agent-setup/*")
	in("runuser", "-u", "freightctl-agent", "--", "/usr/local/bin/freightctl", "agent-enroll", "--server", "https://127.0.0.1:8443",
		"--ca-file", "/var/lib/freightctl-agent-setup/server.pem", "--enrollment-file", "/var/lib/freightctl-agent-setup/branch7.enrollment", "--state-dir", "/var/lib/freightctl-agent",
		"--release-key-file", "/var/lib/freightctl-agent-setup/release.pub")
	in("rm", "-rf", "/var/lib/freightctl-agent-setup")
	if target := in("readlink", "/var/lib/freightctl-agent/current"); target != "releases/0/freightctl" {
		t.Fatal("enrollment did not seed release 0", target)
	}

	// The unit: written by agent-service, checked by systemd itself.
	unitPath := "/etc/systemd/system/freightctl-agent.service"
	in("/usr/local/bin/freightctl", "agent-service", "--manager", "systemd", "--state-dir", "/var/lib/freightctl-agent", "--user", "freightctl-agent",
		"--folder", "outbox=/srv/outbox", "--interval", "5s", "--output", unitPath)
	if out, err := docker("exec", host, "systemd-analyze", "verify", unitPath); err != nil || strings.Contains(out, "freightctl-agent.service:") {
		t.Fatalf("systemd-analyze verify: %v\n%s", err, out)
	}
	security := in("sh", "-c", "systemd-analyze security --no-pager freightctl-agent.service | tail -n 1")
	in("systemctl", "daemon-reload")
	in("systemctl", "enable", "--now", "freightctl-agent.service")

	status := func() store.Agent {
		t.Helper()
		var a store.Agent
		if json.Unmarshal(cli("agent-status", "--agent-id", enrollment.AgentID), &a) != nil {
			t.Fatal("agent status")
		}
		return a
	}
	show := func() map[string]string {
		t.Helper()
		m := map[string]string{}
		for _, line := range strings.Split(in("systemctl", "show", "freightctl-agent.service", "-p", "ActiveState", "-p", "SubState", "-p", "NRestarts",
			"-p", "ExecMainStatus", "-p", "ExecMainPID", "-p", "Result"), "\n") {
			k, v, _ := strings.Cut(line, "=")
			m[k] = v
		}
		return m
	}
	waitFor := func(what string, limit time.Duration, ok func() bool) {
		t.Helper()
		for deadline := time.Now().Add(limit); !ok(); time.Sleep(500 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("%s: agent %+v, unit %v", what, status(), show())
			}
		}
	}
	waitFor("first check-in as release-1", 60*time.Second, func() bool {
		a := status()
		return a.Presence != nil && a.Presence.Version == "release-1" && a.Presence.Platform == "linux/"+arch
	})
	first := status().Presence.StartedAt

	job := func(name, body string) store.AgentJob {
		t.Helper()
		writeProtectedCLIReference(t, path(name+".json"), []byte(strings.ReplaceAll(body, "AGENT", enrollment.AgentID)))
		var created store.AgentJobCommandResult
		if json.Unmarshal(cli("agent-job-create", "--request-file", path(name+".json"), "--idempotency-key", name), &created) != nil {
			t.Fatal("job", name)
		}
		var j store.AgentJob
		waitFor("job "+name, 90*time.Second, func() bool {
			if json.Unmarshal(cli("agent-job-status", "--agent-job-id", created.Job.ID), &j) != nil {
				t.Fatal("job status")
			}
			return j.State == "succeeded" || j.State == "failed" || j.State == "cancelled"
		})
		return j
	}

	// 1. Inside the sandbox the agent collects from the folder it was given.
	files := map[string]string{"orders-1.csv": "id,qty\n1,5\n", "orders-2.csv": "id,qty\n2,7\n"}
	for name, data := range files {
		in("runuser", "-u", "freightctl-agent", "--", "sh", "-c", "printf '%s' '"+data+"' > /srv/outbox/"+name)
	}
	if j := job("collect", `{"agent_id":"AGENT","kind":"collect","folder":"outbox","remote_path":"/in","lease_seconds":60}`); j.State != "succeeded" || !strings.Contains(string(j.Result), `"stored"`) {
		t.Fatalf("collect under the unit: %+v %s", j, j.Result)
	}
	for name, data := range files {
		if code, body := call("GET", "/namespace/file?path="+url.QueryEscape("/branch7/in/"+name), ""); code != 200 || body != strings.TrimSpace(data) {
			t.Fatalf("custody copy of %s: %d", name, code)
		}
	}

	// 2. A signed release: installed, exit 75, systemd starts `current`.
	if j := job("update", `{"agent_id":"AGENT","kind":"update","remote_path":"/releases/2/release.json","lease_seconds":120,"max_attempts":2}`); j.State != "succeeded" || !strings.Contains(string(j.Result), `"installed"`) {
		t.Fatalf("update under the unit: %+v %s", j, j.Result)
	}
	waitFor("restart into release-2", 60*time.Second, func() bool {
		a := status()
		return a.Presence != nil && a.Presence.Version == "release-2" && a.Presence.StartedAt.After(first)
	})
	if u := show(); u["NRestarts"] != "1" || u["ActiveState"] != "active" {
		t.Fatalf("after the update: %v", u)
	}
	if target := in("readlink", "/var/lib/freightctl-agent/current"); target != "releases/2/freightctl-2" {
		t.Fatal("current after the update", target)
	}
	if journal := in("journalctl", "-u", "freightctl-agent.service", "--no-pager", "-o", "cat"); !strings.Contains(journal, "status=75") {
		t.Fatalf("systemd did not record exit 75:\n%s", journal)
	}
	second := status().Presence.StartedAt

	// 3. A crash (SIGKILL) is restarted, still release 2.
	in("systemctl", "kill", "--signal=SIGKILL", "freightctl-agent.service")
	waitFor("restart after SIGKILL", 60*time.Second, func() bool {
		a := status()
		return a.Presence != nil && a.Presence.StartedAt.After(second) && a.Presence.Version == "release-2"
	})
	if u := show(); u["NRestarts"] != "2" || u["ActiveState"] != "active" {
		t.Fatalf("after SIGKILL: %v", u)
	}

	// 4. Revoked: exit 78, and systemd leaves it stopped.
	cli("agent-revoke", "--agent-id", enrollment.AgentID, "--idempotency-key", "revoke-branch7")
	waitFor("stop after revocation", 60*time.Second, func() bool {
		u := show()
		return u["ActiveState"] == "failed" && u["ExecMainStatus"] == "78"
	})
	time.Sleep(12 * time.Second) // more than twice RestartSec
	if u := show(); u["ActiveState"] != "failed" || u["NRestarts"] != "2" || u["ExecMainStatus"] != "78" {
		t.Fatalf("a revoked agent was restarted: %v", u)
	}
	journal := in("journalctl", "-u", "freightctl-agent.service", "--no-pager", "-o", "cat")
	credential := in("cat", "/var/lib/freightctl-agent/credential")
	if len(credential) < 32 || strings.Contains(journal, credential) {
		t.Fatal("the journal holds the agent's credential, or the credential is missing")
	}
	failed = false
	t.Logf("%s: unit verified; %s; collected under the sandbox; release 2 installed, exit 75 restarted into it; SIGKILL restarted; revocation exit 78 left stopped (NRestarts 2)", systemdVersion, security)
}

//go:build integration

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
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

// TestRemoteAgentInstallsSignedReleasesAndRefusesTampering runs real
// processes only: freightctl serve over HTTPS on real PostgreSQL, the
// manager CLI, a release builder with its own Ed25519 key, and a
// long-running agent whose host pinned that key at enrollment. The test
// plays the service manager: when the agent exits with status 75 it starts
// <state-dir>/current again.
//
// The agent refuses a release signed by another key, a binary whose bytes
// differ from the signed digest, a release for another platform and a
// manifest that is not one, and keeps running; it installs release 2,
// exits 75, and the restarted process reports release 2's version; it then
// refuses the older release 1 and reports release 2 again as current.
func TestRemoteAgentInstallsSignedReleasesAndRefusesTampering(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
	defer cancel()
	fx := newAgentFixture(t, ctx, "--max-file-bytes", strconv.Itoa(256<<20), "--max-stored-bytes", strconv.Itoa(2<<30))
	pem, _ := os.ReadFile(fx.cert)
	trust, err := secure.TLSConfigWithRoots(pem)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Timeout: 2 * time.Minute, Transport: &http.Transport{TLSClientConfig: trust}}
	managerToken, err := os.ReadFile(fx.manager)
	if err != nil {
		t.Fatal(err)
	}
	prefix := fx.origin + "/v1/tenants/" + fx.scope.Tenant + "/partners/" + fx.scope.Partner
	call := func(method, route string, body []byte, headers map[string]string) (int, []byte) {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, method, prefix+route, bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+string(managerToken))
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		data, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		return resp.StatusCode, data
	}
	for _, dir := range []string{"/branch7", "/branch7/releases", "/branch7/releases/1", "/branch7/releases/2", "/branch7/releases/foreign-key",
		"/branch7/releases/tampered", "/branch7/releases/other-platform", "/branch7/releases/garbage"} {
		if status, body := call("POST", "/namespace/commands", []byte(`{"operation":"mkdir","path":"`+dir+`"}`), map[string]string{"Content-Type": "application/json", "Idempotency-Key": "mkdir" + strings.ReplaceAll(dir, "/", "-")}); status != 201 && status != 200 {
			t.Fatalf("mkdir %s: %d %s", dir, status, body)
		}
	}
	put := func(remote, local string) {
		t.Helper()
		data, err := os.ReadFile(local)
		if err != nil {
			t.Fatal(err)
		}
		if status, body := call("PUT", "/namespace/file?path="+url.QueryEscape(remote), data, map[string]string{"Content-Type": "application/octet-stream",
			"X-File-Size": strconv.Itoa(len(data)), "X-Content-SHA256": secure.Digest(data), "Idempotency-Key": "put-" + secure.Digest([]byte(remote))[:32]}); status != 201 {
			t.Fatalf("put %s: %d %s", remote, status, body)
		}
	}

	// The release builder: its own directory, its own key, and two builds.
	// Release 1 is the binary the agent starts with; release 2 is the same
	// tree built with another version text.
	builder := filepath.Join(t.TempDir(), "release-builder")
	if err = os.Mkdir(builder, 0o700); err != nil {
		t.Fatal(err)
	}
	builderRun := func(name string, args ...string) []byte {
		t.Helper()
		c := exec.CommandContext(ctx, fx.binary, append([]string{name}, args...)...)
		c.Dir = builder
		var stderr bytes.Buffer
		c.Stderr = &stderr
		out, err := c.Output()
		if err != nil {
			t.Fatalf("%s: %v %s", name, err, stderr.Bytes())
		}
		return out
	}
	key, pub := filepath.Join(builder, "release.key"), filepath.Join(builder, "release.pub")
	foreignKey := filepath.Join(builder, "foreign.key")
	builderRun("agent-release-keygen", "--private-key", key, "--public-key", pub)
	builderRun("agent-release-keygen", "--private-key", foreignKey, "--public-key", filepath.Join(builder, "foreign.pub"))
	root, _ := filepath.Abs("../..")
	binaries := map[string]string{}
	for _, release := range []string{"1", "2"} {
		dir := filepath.Join(builder, "build-"+release)
		if err = os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		binaries[release] = filepath.Join(dir, "freightctl")
		build := exec.CommandContext(ctx, "sh", "scripts/go.sh", "build", "-ldflags", "-X main.agentVersion=release-"+release, "-o", binaries[release], "./cmd/freightctl")
		build.Dir = root
		if out, err := build.CombinedOutput(); err != nil {
			t.Fatalf("build release %s: %v %s", release, err, out)
		}
	}
	sign := func(name, signingKey, binary, release, platform string) string {
		t.Helper()
		manifest := filepath.Join(builder, name+".release.json")
		builderRun("agent-release-sign", "--private-key", signingKey, "--binary", binary, "--release", release, "--version", "release-"+release, "--platform", platform, "--output", manifest)
		return manifest
	}
	platform := agentPlatform()
	put("/branch7/releases/1/release.json", sign("r1", key, binaries["1"], "1", platform))
	put("/branch7/releases/1/freightctl", binaries["1"])
	put("/branch7/releases/2/release.json", sign("r2", key, binaries["2"], "2", platform))
	put("/branch7/releases/2/freightctl", binaries["2"])
	// Release 5 is genuine bytes signed by a key the agent never pinned.
	put("/branch7/releases/foreign-key/release.json", sign("foreign", foreignKey, binaries["2"], "5", platform))
	put("/branch7/releases/foreign-key/freightctl", binaries["2"])
	// Release 6 signs release 2's digest, but the server holds other bytes.
	put("/branch7/releases/tampered/release.json", sign("tampered", key, binaries["2"], "6", platform))
	put("/branch7/releases/tampered/freightctl", binaries["1"])
	put("/branch7/releases/other-platform/release.json", sign("other-platform", key, binaries["2"], "7", "plan9/386"))
	garbage := filepath.Join(builder, "garbage.json")
	if err = os.WriteFile(garbage, []byte(`{"payload_base64":"e30=","signature_base64":"","key_sha256_der":""}`), 0o600); err != nil {
		t.Fatal(err)
	}
	put("/branch7/releases/garbage/release.json", garbage)

	// Enroll an agent that may only list and read, pinning the release key.
	request := filepath.Join(fx.server, "enrollment-request.json")
	if err = os.WriteFile(request, []byte(`{"label":"Branch 7 server","namespace_root":"/branch7","permissions":["list","read"],"max_jobs":1,"lifetime_seconds":900}`), 0o600); err != nil {
		t.Fatal(err)
	}
	enrollment := filepath.Join(fx.server, "branch7.enrollment")
	if out, err := fx.cli("agent-enrollment-create", "--request-file", request, "--idempotency-key", "enroll-branch7", "--output", enrollment); err != nil {
		t.Fatal(err, string(out))
	}
	var file agentEnrollmentFile
	if saved, err := os.ReadFile(enrollment); err != nil || json.Unmarshal(saved, &file) != nil {
		t.Fatal("enrollment file", err)
	}
	hostKey := filepath.Join(fx.host, "release.pub")
	if data, err := os.ReadFile(pub); err != nil || os.WriteFile(hostKey, data, 0o600) != nil {
		t.Fatal("give the agent host the public key", err)
	}
	state := filepath.Join(fx.host, "state")
	if _, stderr, err := fx.hostRun("agent-enroll", "--server", fx.origin, "--ca-file", fx.ca, "--enrollment-file", enrollment, "--state-dir", state, "--release-key-file", hostKey); err != nil {
		t.Fatal(err, string(stderr))
	}

	// The service manager: start a binary as the agent; report its exit.
	var agent *exec.Cmd
	var agentLog *os.File
	var exited chan error
	startAgent := func(binary string) {
		t.Helper()
		var err error
		if agentLog, err = os.CreateTemp(fx.host, "agent-*.log"); err != nil {
			t.Fatal(err)
		}
		agent = exec.CommandContext(ctx, binary, "agent", "--state-dir", state, "--interval", "5s")
		agent.Dir, agent.Stderr = fx.host, agentLog
		if err = agent.Start(); err != nil {
			t.Fatal(err)
		}
		exited = make(chan error, 1)
		go func(c *exec.Cmd, done chan error) { done <- c.Wait() }(agent, exited)
	}
	t.Cleanup(func() {
		if agent != nil && agent.ProcessState == nil {
			agent.Process.Kill()
			<-exited
		}
	})
	startAgent(binaries["1"])

	job := func(name, manifest string) string {
		t.Helper()
		p := filepath.Join(fx.server, name+".json")
		if err := os.WriteFile(p, []byte(`{"agent_id":"`+file.AgentID+`","kind":"update","remote_path":"`+manifest+`","lease_seconds":60,"max_attempts":2}`), 0o600); err != nil {
			t.Fatal(err)
		}
		out, err := fx.cli("agent-job-create", "--request-file", p, "--idempotency-key", name)
		if err != nil {
			t.Fatal(err)
		}
		var created store.AgentJobCommandResult
		if json.Unmarshal(out, &created) != nil || created.Job.State != "queued" || created.Job.Folder != "self" {
			t.Fatalf("job: %s", out)
		}
		return created.Job.ID
	}
	await := func(id string) store.AgentJob {
		t.Helper()
		for deadline := time.Now().Add(2 * time.Minute); ; time.Sleep(250 * time.Millisecond) {
			out, err := fx.cli("agent-job-status", "--agent-job-id", id)
			if err != nil {
				t.Fatal(err)
			}
			var j store.AgentJob
			if json.Unmarshal(out, &j) != nil {
				t.Fatalf("status: %s", out)
			}
			if j.State == "succeeded" || j.State == "failed" || j.State == "cancelled" {
				return j
			}
			if time.Now().After(deadline) {
				log, _ := os.ReadFile(agentLog.Name())
				t.Fatalf("job %s: %+v\n%s", id, j, log)
			}
		}
	}
	outcome := func(j store.AgentJob) string {
		var r struct {
			Files []store.AgentJobFile `json:"files"`
		}
		if json.Unmarshal(j.Result, &r) != nil || len(r.Files) != 1 {
			t.Fatalf("result: %s", j.Result)
		}
		return r.Files[0].Outcome
	}
	running := func() {
		t.Helper()
		select {
		case err := <-exited:
			log, _ := os.ReadFile(agentLog.Name())
			t.Fatalf("the agent stopped: %v\n%s", err, log)
		default:
		}
	}
	// Enrollment seeded release 0 (a copy of the enrolling program) behind
	// current; a refused release must leave it there.
	noCurrent := func() {
		t.Helper()
		if target, err := os.Readlink(filepath.Join(state, "current")); err != nil || target != filepath.Join("releases", "0", agentProgramName()) {
			t.Fatal("a refused release changed current", target, err)
		}
		if _, err := os.Lstat(filepath.Join(state, "release.json")); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("a refused release left a release record", err)
		}
	}

	// 1. Refusals: each fails once, with its reason, and changes nothing.
	for name, want := range map[string]string{
		"foreign-key":    "release_untrusted_key",
		"tampered":       "release_digest_mismatch",
		"other-platform": "release_platform_mismatch",
		"garbage":        "release_manifest_invalid",
	} {
		j := await(job("update-"+name, "/releases/"+name+"/release.json"))
		if j.State != "failed" || !strings.HasPrefix(j.Error, want) || j.Attempt != 1 {
			t.Fatalf("%s: %+v", name, j)
		}
		running()
		noCurrent()
	}

	// 2. Release 2: verified, staged, made current, reported; then the agent
	// exits 75 for the service manager.
	installed := await(job("update-2", "/releases/2/release.json"))
	if installed.State != "succeeded" || outcome(installed) != "installed" {
		t.Fatalf("install: %+v %s", installed, installed.Result)
	}
	select {
	case err := <-exited:
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() != agentRestartStatus {
			log, _ := os.ReadFile(agentLog.Name())
			t.Fatalf("agent exit after install: %v\n%s", err, log)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("the agent did not exit after installing")
	}
	target, err := os.Readlink(filepath.Join(state, "current"))
	if err != nil || target != filepath.Join("releases", "2", "freightctl") {
		t.Fatal("current", target, err)
	}
	want, _ := os.ReadFile(binaries["2"])
	if got, err := os.ReadFile(filepath.Join(state, "current")); err != nil || !bytes.Equal(got, want) {
		t.Fatal("installed bytes differ from release 2", err)
	}
	if info, err := os.Stat(filepath.Join(state, "current")); err != nil || info.Mode().Perm() != 0o700 {
		t.Fatal("installed mode", info, err)
	}
	record, err := readInstalled(state)
	if err != nil || record.Release != 2 || record.SHA256 != secure.Digest(want) {
		t.Fatal("release record", record, err)
	}

	// 3. The service manager starts current; it checks in as release 2.
	startAgent(filepath.Join(state, "current"))
	for deadline := time.Now().Add(time.Minute); ; time.Sleep(250 * time.Millisecond) {
		out, err := fx.cli("agent-status", "--agent-id", file.AgentID)
		if err != nil {
			t.Fatal(err)
		}
		var a store.Agent
		if json.Unmarshal(out, &a) == nil && a.Presence != nil && a.Presence.Version == "release-2" {
			break
		}
		if time.Now().After(deadline) {
			log, _ := os.ReadFile(agentLog.Name())
			t.Fatalf("release 2 never checked in: %s\n%s", out, log)
		}
	}

	// 4. The older release 1, though properly signed, is refused; release 2
	// again is reported as current and the agent keeps running.
	old := await(job("update-1", "/releases/1/release.json"))
	if old.State != "failed" || !strings.HasPrefix(old.Error, "release_downgrade_refused") {
		t.Fatalf("downgrade: %+v", old)
	}
	same := await(job("update-2-again", "/releases/2/release.json"))
	if same.State != "succeeded" || outcome(same) != "current" {
		t.Fatalf("same release: %+v %s", same, same.Result)
	}
	time.Sleep(time.Second)
	running()
	if target, err = os.Readlink(filepath.Join(state, "current")); err != nil || target != filepath.Join("releases", "2", "freightctl") {
		t.Fatal("current moved", target, err)
	}
	agent.Process.Signal(os.Interrupt)
	if err = <-exited; err != nil {
		t.Fatal("stopping release 2", err)
	}
	log, _ := os.ReadFile(agentLog.Name())
	t.Logf("installed release 2 (%d bytes, sha256 %s); refused foreign key, tampered bytes, other platform, garbage and downgrade\n%s", len(want), secure.Digest(want), log)
}

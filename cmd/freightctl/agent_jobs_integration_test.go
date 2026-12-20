//go:build integration

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"math/rand/v2"
	"net/http"
	"net/url"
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

// TestRemoteAgentCollectsAndDeliversWithLeasesAndFencing runs the real
// freightctl agent against the real server: it collects a folder into
// custody and moves the sent files aside, delivers custody files into a
// folder (written, identical, conflict), refuses a folder its operator did
// not allow, is killed in the middle of a large upload and, after the lease
// lapses, finishes the job with a higher fence and one stored copy, while a
// report for the old fence is refused; it is rotated to its proposed
// credential in the middle of another large upload, which still finishes;
// revocation releases its queue.
func TestRemoteAgentCollectsAndDeliversWithLeasesAndFencing(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
	defer cancel()
	fx := newAgentFixture(t, ctx, "--max-file-bytes", strconv.Itoa(256<<20), "--max-stored-bytes", strconv.Itoa(1<<30))
	pem, _ := os.ReadFile(fx.cert)
	trust, err := secure.TLSConfigWithRoots(pem)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Timeout: time.Minute, Transport: &http.Transport{TLSClientConfig: trust}}
	managerToken, err := os.ReadFile(fx.manager)
	if err != nil {
		t.Fatal(err)
	}
	prefix := fx.origin + "/v1/tenants/" + fx.scope.Tenant + "/partners/" + fx.scope.Partner
	call := func(method, route string, bearer []byte, body []byte, headers map[string]string) (int, []byte) {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, method, prefix+route, bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+string(bearer))
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		data, err := io.ReadAll(io.LimitReader(resp.Body, 512<<20))
		if err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode, data
	}
	// Namespace folders carry modes like POSIX directories: the agent is
	// another account, so the folder it collects into must allow others to
	// write; the delivered files stay readable with their default mode.
	for _, dir := range []string{"/branch7", "/branch7/in", "/branch7/out"} {
		mode := map[bool]string{true: `,"mode":511`}[dir == "/branch7/in"]
		if status, body := call("POST", "/namespace/commands", managerToken, []byte(`{"operation":"mkdir","path":"`+dir+`"`+mode+`}`), map[string]string{"Content-Type": "application/json", "Idempotency-Key": "mkdir" + strings.ReplaceAll(dir, "/", "-")}); status != 201 && status != 200 {
			t.Fatalf("mkdir %s: %d %s", dir, status, body)
		}
	}
	put := func(p string, data []byte) {
		t.Helper()
		if status, body := call("PUT", "/namespace/file?path="+url.QueryEscape(p), managerToken, data, map[string]string{"Content-Type": "application/octet-stream",
			"X-File-Size": strconv.Itoa(len(data)), "X-Content-SHA256": secure.Digest(data), "Idempotency-Key": "put-" + secure.Digest([]byte(p))[:32]}); status != 201 {
			t.Fatalf("put %s: %d %s", p, status, body)
		}
	}
	get := func(p string) (int, []byte) {
		t.Helper()
		return call("GET", "/namespace/file?path="+url.QueryEscape(p), managerToken, nil, nil)
	}
	priceList := []byte("sku,price\r\nA-1,10.00\r\nB-2,12.50\n")
	put("/branch7/out/price-list.csv", priceList)
	put("/branch7/out/notice.txt", []byte("remote notice v2\n"))

	// Enroll the agent with root /branch7 and two concurrent jobs.
	request := filepath.Join(fx.server, "enrollment-request.json")
	if err := os.WriteFile(request, []byte(`{"label":"Branch 7 server","namespace_root":"/branch7","permissions":["list","read","write"],"max_jobs":2,"lifetime_seconds":900}`), 0o600); err != nil {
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
	state := filepath.Join(fx.host, "state")
	if _, stderr, err := fx.hostRun("agent-enroll", "--server", fx.origin, "--ca-file", fx.ca, "--enrollment-file", enrollment, "--state-dir", state); err != nil {
		t.Fatal(err, string(stderr))
	}
	agentToken := func() []byte {
		b, err := os.ReadFile(filepath.Join(state, "credential"))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	outbox, inbox := filepath.Join(fx.host, "outbox"), filepath.Join(fx.host, "inbox")
	for _, d := range []string{outbox, inbox} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	local := map[string][]byte{"orders-0001.csv": []byte("id,qty\r\n1,5\r\n2,7\n"), "orders-0002.csv": []byte("id,qty\n3,9\n"), "empty.txt": {}}
	for name, data := range local {
		if err := os.WriteFile(filepath.Join(outbox, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(inbox, "notice.txt"), []byte("local notice v1\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	var agent *exec.Cmd
	var agentLog *os.File
	var exited chan error
	startAgent := func() {
		t.Helper()
		var err error
		if agentLog, err = os.CreateTemp(fx.host, "agent-*.log"); err != nil {
			t.Fatal(err)
		}
		agent = exec.CommandContext(ctx, fx.binary, "agent", "--state-dir", state, "--interval", "5s", "--folder", "outbox="+outbox, "--folder", "inbox="+inbox)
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
	startAgent()

	job := func(name, body string) string {
		t.Helper()
		p := filepath.Join(fx.server, name+".json")
		if err := os.WriteFile(p, []byte(strings.ReplaceAll(body, "AGENT", file.AgentID)), 0o600); err != nil {
			t.Fatal(err)
		}
		out, err := fx.cli("agent-job-create", "--request-file", p, "--idempotency-key", name)
		if err != nil {
			t.Fatal(err)
		}
		var created store.AgentJobCommandResult
		if json.Unmarshal(out, &created) != nil || created.Job.State != "queued" {
			t.Fatalf("job: %s", out)
		}
		return created.Job.ID
	}
	status := func(id string) store.AgentJob {
		t.Helper()
		out, err := fx.cli("agent-job-status", "--agent-job-id", id)
		if err != nil {
			t.Fatal(err)
		}
		var j store.AgentJob
		if json.Unmarshal(out, &j) != nil {
			t.Fatalf("status: %s", out)
		}
		return j
	}
	await := func(id string, done func(store.AgentJob) bool) store.AgentJob {
		t.Helper()
		for deadline := time.Now().Add(90 * time.Second); ; time.Sleep(250 * time.Millisecond) {
			if j := status(id); done(j) {
				return j
			}
			if time.Now().After(deadline) {
				log, _ := os.ReadFile(agentLog.Name())
				t.Fatalf("job %s: %+v\n%s", id, status(id), log)
			}
		}
	}
	finished := func(j store.AgentJob) bool {
		return j.State == "succeeded" || j.State == "failed" || j.State == "cancelled"
	}
	files := func(j store.AgentJob) map[string]store.AgentJobFile {
		var r struct {
			Files []store.AgentJobFile `json:"files"`
			Error string               `json:"error"`
		}
		if json.Unmarshal(j.Result, &r) != nil {
			t.Fatalf("result: %s", j.Result)
		}
		m := map[string]store.AgentJobFile{}
		for _, f := range r.Files {
			m[f.Name] = f
		}
		return m
	}

	// 1. Collect: every file goes into /branch7/in byte for byte and moves
	// into .freightctl-sent.
	collected := await(job("collect-outbox", `{"agent_id":"AGENT","kind":"collect","folder":"outbox","remote_path":"/in","lease_seconds":30}`), finished)
	if collected.State != "succeeded" || collected.Fence != 1 || len(files(collected)) != 3 {
		t.Fatalf("collect: %+v %s", collected, collected.Result)
	}
	for name, data := range local {
		if f := files(collected)[name]; f.Outcome != "stored" || f.SHA256 != secure.Digest(data) || f.FileID == "" {
			t.Fatalf("collected %s: %+v", name, f)
		}
		if status, body := get("/branch7/in/" + name); status != 200 || !bytes.Equal(body, data) {
			t.Fatalf("custody copy of %s: %d", name, status)
		}
		if _, err := os.Lstat(filepath.Join(outbox, name)); !os.IsNotExist(err) {
			t.Fatal("a sent file stayed in the folder", name)
		}
		if sent, err := os.ReadFile(filepath.Join(outbox, agentSentFolder, name)); err != nil || !bytes.Equal(sent, data) {
			t.Fatal("a sent file was not moved aside", name, err)
		}
	}
	// The same name again with other content is a conflict and stays.
	if err := os.WriteFile(filepath.Join(outbox, "orders-0002.csv"), []byte("id,qty\n3,10\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	again := await(job("collect-again", `{"agent_id":"AGENT","kind":"collect","folder":"outbox","remote_path":"/in","lease_seconds":30}`), finished)
	if f := files(again)["orders-0002.csv"]; again.State != "succeeded" || f.Outcome != "conflict" {
		t.Fatalf("second collect: %+v %s", again, again.Result)
	}
	if _, err := os.Lstat(filepath.Join(outbox, "orders-0002.csv")); err != nil {
		t.Fatal("a conflicting file was moved", err)
	}
	os.Remove(filepath.Join(outbox, "orders-0002.csv"))

	// 2. Deliver: written; the same again identical; a different local file
	// with the same name is a conflict and is not touched.
	delivered := await(job("deliver-price-list", `{"agent_id":"AGENT","kind":"deliver","folder":"inbox","remote_path":"/out/price-list.csv","lease_seconds":30}`), finished)
	if f := files(delivered)["price-list.csv"]; delivered.State != "succeeded" || f.Outcome != "written" {
		t.Fatalf("deliver: %+v %s", delivered, delivered.Result)
	}
	if got, err := os.ReadFile(filepath.Join(inbox, "price-list.csv")); err != nil || !bytes.Equal(got, priceList) {
		t.Fatal("delivered bytes differ", err)
	}
	if f := files(await(job("deliver-again", `{"agent_id":"AGENT","kind":"deliver","folder":"inbox","remote_path":"/out/price-list.csv","lease_seconds":30}`), finished))["price-list.csv"]; f.Outcome != "identical" {
		t.Fatalf("second deliver: %+v", f)
	}
	if f := files(await(job("deliver-conflict", `{"agent_id":"AGENT","kind":"deliver","folder":"inbox","remote_path":"/out/notice.txt","lease_seconds":30}`), finished))["notice.txt"]; f.Outcome != "conflict" {
		t.Fatalf("conflicting deliver: %+v", f)
	}
	if got, _ := os.ReadFile(filepath.Join(inbox, "notice.txt")); string(got) != "local notice v1\n" {
		t.Fatal("a conflicting delivery overwrote a local file")
	}
	if entries, _ := os.ReadDir(inbox); len(entries) != 2 {
		t.Fatal("temporary files left in the folder", entries)
	}

	// 3. A folder this agent host does not offer: failed, with the reason.
	if j := await(job("collect-elsewhere", `{"agent_id":"AGENT","kind":"collect","folder":"payroll","remote_path":"/in","lease_seconds":30}`), finished); j.State != "failed" || !strings.Contains(string(j.Result), "folder_not_allowed") {
		t.Fatalf("unknown folder: %+v %s", j, j.Result)
	}

	// 4. Crash: the agent is killed while uploading a 160 MiB file. Its lease
	// lapses; the restarted agent leases the job again with fence 2 and
	// finishes it, and custody holds one copy.
	big := make([]byte, 160<<20)
	rng := rand.New(rand.NewChaCha8([32]byte{7}))
	for i := 0; i < len(big); i += 8 {
		v := rng.Uint64()
		for k := 0; k < 8; k++ {
			big[i+k] = byte(v >> (8 * k))
		}
	}
	if err := os.WriteFile(filepath.Join(outbox, "archive.bin"), big, 0o600); err != nil {
		t.Fatal(err)
	}
	crashID := job("collect-large", `{"agent_id":"AGENT","kind":"collect","folder":"outbox","remote_path":"/in","lease_seconds":30,"max_attempts":3}`)
	for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		log, _ := os.ReadFile(agentLog.Name())
		if bytes.Contains(log, []byte(crashID)) && bytes.Contains(log, []byte("job started")) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("large job did not start: %s", log)
		}
	}
	time.Sleep(150 * time.Millisecond)
	if err := agent.Process.Signal(syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	<-exited
	held := status(crashID)
	if held.State != "leased" || held.Fence != 1 {
		t.Fatalf("killed before the lease was taken, or after the job finished: %+v (rerun; the window is the 160 MiB upload)", held)
	}
	if _, err := os.Lstat(filepath.Join(outbox, "archive.bin")); err != nil {
		t.Fatal("the killed agent moved the file", err)
	}
	t.Logf("agent killed holding fence 1 (lease until %s)", held.LeaseExpiresAt.Format(time.RFC3339))
	startAgent()
	recovered := await(crashID, finished)
	if recovered.State != "succeeded" || recovered.Fence != 2 || recovered.Attempt != 2 {
		t.Fatalf("recovery: %+v %s", recovered, recovered.Result)
	}
	if f := files(recovered)["archive.bin"]; (f.Outcome != "stored" && f.Outcome != "replayed") || f.SHA256 != secure.Digest(big) {
		t.Fatalf("recovered file: %+v", f)
	}
	if status, body := get("/branch7/in/archive.bin"); status != 200 || !bytes.Equal(body, big) {
		t.Fatal("custody copy of the large file differs", status)
	}
	stale, _ := json.Marshal(store.AgentJobReport{Fence: 1, Files: []store.AgentJobFile{}})
	if status, body := call("POST", "/agent-jobs/"+crashID+"/complete", agentToken(), stale, map[string]string{"Content-Type": "application/json"}); status != 409 || !strings.Contains(string(body), "agent_job_lease_lost") {
		t.Fatalf("stale fence report: %d %s", status, body)
	}
	t.Logf("recovered with fence %d, outcome %s", recovered.Fence, files(recovered)["archive.bin"].Outcome)

	// 4b. Rotation during a live upload (GOAL section 7): the manager
	// rotates the agent to the credential it proposed while a 160 MiB
	// collect is under way. When the old credential is refused the agent
	// promotes its next one, and the job finishes with the exact bytes and
	// one custody copy; afterwards the old credential is refused and the
	// new one accepted.
	before := agentToken()
	if err := os.WriteFile(filepath.Join(outbox, "rotation.bin"), big, 0o600); err != nil {
		t.Fatal(err)
	}
	rotateID := job("collect-during-rotation", `{"agent_id":"AGENT","kind":"collect","folder":"outbox","remote_path":"/in","lease_seconds":30,"max_attempts":3}`)
	for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		log, _ := os.ReadFile(agentLog.Name())
		if bytes.Contains(log, []byte(rotateID)) && bytes.Contains(log, []byte("job started")) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the job to rotate under did not start: %s", log)
		}
	}
	time.Sleep(150 * time.Millisecond)
	if _, err := fx.cli("agent-rotate", "--agent-id", file.AgentID, "--idempotency-key", "rotate-during-upload"); err != nil {
		t.Fatal("rotate during the upload", err)
	}
	if j := status(rotateID); j.State != "leased" {
		t.Fatalf("rotated after the job had finished: %+v (rerun; the window is the 160 MiB upload)", j)
	}
	rotated := await(rotateID, finished)
	if rotated.State != "succeeded" {
		t.Fatalf("the job under rotation: %+v %s", rotated, rotated.Result)
	}
	if f := files(rotated)["rotation.bin"]; (f.Outcome != "stored" && f.Outcome != "replayed") || f.SHA256 != secure.Digest(big) {
		t.Fatalf("the file uploaded under rotation: %+v", f)
	}
	if status, body := get("/branch7/in/rotation.bin"); status != 200 || !bytes.Equal(body, big) {
		t.Fatal("custody copy of the file uploaded under rotation differs", status)
	}
	after := agentToken()
	if bytes.Equal(after, before) {
		t.Fatal("the agent still holds its old credential after the rotation")
	}
	if status, _ := call("GET", "/identity", before, nil, nil); status != http.StatusUnauthorized {
		t.Fatal("the rotated-away credential still works", status)
	}
	if status, _ := call("GET", "/identity", after, nil, nil); status != http.StatusOK {
		t.Fatal("the agent's new credential is refused", status)
	}
	t.Logf("rotated during the upload; the job finished with fence %d", rotated.Fence)

	// 5. Revocation releases the queue; the agent stops.
	if err := agent.Process.Signal(syscall.SIGSTOP); err != nil {
		t.Fatal(err)
	}
	queued := job("collect-after-stop", `{"agent_id":"AGENT","kind":"collect","folder":"outbox","remote_path":"/in","lease_seconds":30}`)
	if _, err := fx.cli("agent-revoke", "--agent-id", file.AgentID, "--idempotency-key", "revoke-branch7"); err != nil {
		t.Fatal(err)
	}
	if j := status(queued); j.State != "cancelled" || j.Error != "agent_revoked" {
		t.Fatalf("queued job after revocation: %+v", j)
	}
	agent.Process.Signal(syscall.SIGCONT)
	select {
	case err := <-exited:
		if err == nil {
			t.Fatal("a revoked agent exited successfully")
		}
	case <-time.After(30 * time.Second):
		t.Fatal("a revoked agent kept running")
	}
	logs, _ := os.ReadFile(agentLog.Name())
	if bytes.Contains(logs, agentToken()) {
		t.Fatal("the agent log holds its credential")
	}
}

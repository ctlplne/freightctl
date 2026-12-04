//go:build integration

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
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

// TestRemoteAgentDrainsAFolderThroughARecurringJob runs the real freightctl
// agent against the real server with a recurring draining collect made by
// the manager's CLI. The folder holds 250 files plus one whose name custody
// already holds with other content, so every run meets that conflict first.
// One run takes at most 100 files; because each full run moved files out,
// the next run starts at once, and three runs empty the folder without
// waiting the hour-long interval. The short third run ends the drain; a file
// written afterwards waits for the next due time; pause and cancel stop the
// schedule.
func TestRemoteAgentDrainsAFolderThroughARecurringJob(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	fx := newAgentFixture(t, ctx)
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
		data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		if err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode, data
	}
	for _, dir := range []string{"/branch7", "/branch7/in"} {
		mode := map[bool]string{true: `,"mode":511`}[dir == "/branch7/in"]
		if status, body := call("POST", "/namespace/commands", []byte(`{"operation":"mkdir","path":"`+dir+`"`+mode+`}`), map[string]string{"Content-Type": "application/json", "Idempotency-Key": "mkdir" + strings.ReplaceAll(dir, "/", "-")}); status != 201 && status != 200 {
			t.Fatalf("mkdir %s: %d %s", dir, status, body)
		}
	}
	// Custody already holds a-conflict.csv with other content.
	held := []byte("custody copy\n")
	if status, body := call("PUT", "/namespace/file?path="+url.QueryEscape("/branch7/in/a-conflict.csv"), held, map[string]string{"Content-Type": "application/octet-stream",
		"X-File-Size": strconv.Itoa(len(held)), "X-Content-SHA256": secure.Digest(held), "Idempotency-Key": "put-held"}); status != 201 {
		t.Fatalf("put: %d %s", status, body)
	}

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
	outbox := filepath.Join(fx.host, "outbox")
	if err := os.Mkdir(outbox, 0o700); err != nil {
		t.Fatal(err)
	}
	local := map[string][]byte{"a-conflict.csv": []byte("local copy\n")}
	for i := 1; i <= 250; i++ {
		local[fmt.Sprintf("order-%04d.csv", i)] = []byte(fmt.Sprintf("id,qty\n%d,%d\n", i, i%7))
	}
	for name, data := range local {
		if err := os.WriteFile(filepath.Join(outbox, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	agentLog, err := os.CreateTemp(fx.host, "agent-*.log")
	if err != nil {
		t.Fatal(err)
	}
	agent := exec.CommandContext(ctx, fx.binary, "agent", "--state-dir", state, "--interval", "5s", "--folder", "outbox="+outbox)
	agent.Dir, agent.Stderr = fx.host, agentLog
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

	scheduleFile := filepath.Join(fx.server, "schedule.json")
	if err := os.WriteFile(scheduleFile, []byte(`{"agent_id":"`+file.AgentID+`","kind":"collect","folder":"outbox","remote_path":"/in","lease_seconds":60,"interval_seconds":3600,"drain":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := fx.cli("agent-schedule-create", "--request-file", scheduleFile, "--idempotency-key", "drain-outbox")
	var created store.AgentJobScheduleResult
	if err != nil || json.Unmarshal(out, &created) != nil || created.Schedule.State != "active" || created.Schedule.MaxFiles != 100 {
		t.Fatalf("schedule: %s %v", out, err)
	}
	scheduleID := created.Schedule.ID
	status := func() store.AgentJobSchedule {
		t.Helper()
		out, err := fx.cli("agent-schedule-status", "--agent-schedule-id", scheduleID)
		var s store.AgentJobSchedule
		if err != nil || json.Unmarshal(out, &s) != nil {
			t.Fatalf("schedule status: %s %v", out, err)
		}
		return s
	}
	jobs := func() []store.AgentJob {
		t.Helper()
		out, err := fx.cli("agent-job-list", "--agent-id", file.AgentID, "--agent-limit", "100")
		var page store.AgentJobPage
		if err != nil || json.Unmarshal(out, &page) != nil {
			t.Fatalf("jobs: %s %v", out, err)
		}
		return page.Jobs
	}
	outcomes := func(j store.AgentJob) map[string]int {
		var r struct {
			Files []store.AgentJobFile `json:"files"`
		}
		if json.Unmarshal(j.Result, &r) != nil {
			t.Fatalf("result: %s", j.Result)
		}
		m := map[string]int{}
		for _, f := range r.Files {
			m[f.Outcome]++
		}
		return m
	}

	// The drain: three runs, one after another, no interval in between.
	started := time.Now()
	var runs []store.AgentJob
	for deadline := time.Now().Add(2 * time.Minute); ; time.Sleep(500 * time.Millisecond) {
		runs = jobs()
		if len(runs) == 3 && runs[0].State == "succeeded" && runs[1].State == "succeeded" && runs[2].State == "succeeded" {
			break
		}
		if time.Now().After(deadline) {
			log, _ := os.ReadFile(agentLog.Name())
			t.Fatalf("drain did not finish: %+v\n%s", runs, log)
		}
	}
	drainTook := time.Since(started)
	// Newest first: the last run was short (52 files left after 2×99, plus
	// the conflict), the first two full.
	want := []map[string]int{{"stored": 52, "conflict": 1}, {"stored": 99, "conflict": 1}, {"stored": 99, "conflict": 1}}
	for i, j := range runs {
		if j.ScheduleID == nil || *j.ScheduleID != scheduleID || j.Kind != "collect" || j.Folder != "outbox" || j.RemotePath != "/in" || j.MaxFiles != 100 {
			t.Fatalf("run %d is not the schedule's: %+v", i, j)
		}
		if got := outcomes(j); fmt.Sprint(got) != fmt.Sprint(want[i]) {
			t.Fatalf("run %d outcomes %v, want %v", i, got, want[i])
		}
	}
	s := status()
	if s.Fires != 3 || s.FiredJobID == nil || *s.FiredJobID != runs[0].ID || s.State != "active" || s.NextDueAt.Before(runs[0].CreatedAt.Add(59*time.Minute)) {
		t.Fatalf("schedule after the drain: %+v", s)
	}
	// Every order file is in custody byte for byte and moved aside; the
	// conflicting file stayed, and custody kept its own copy.
	for name, data := range local {
		got, gotErr := os.ReadFile(filepath.Join(outbox, name))
		code, body := call("GET", "/namespace/file?path="+url.QueryEscape("/branch7/in/"+name), nil, nil)
		if name == "a-conflict.csv" {
			if gotErr != nil || !bytes.Equal(got, data) || code != 200 || !bytes.Equal(body, held) {
				t.Fatal("the conflict was not left alone on both sides")
			}
			continue
		}
		if code != 200 || !bytes.Equal(body, data) {
			t.Fatalf("custody copy of %s: %d", name, code)
		}
		if !os.IsNotExist(gotErr) {
			t.Fatal("a sent file stayed", name)
		}
	}
	if sent, _ := os.ReadDir(filepath.Join(outbox, agentSentFolder)); len(sent) != 250 {
		t.Fatalf("%d files moved aside, want 250", len(sent))
	}

	// After the short run, a new file waits for the next due time: two more
	// check-ins pass with no new run.
	if err := os.WriteFile(filepath.Join(outbox, "order-0251.csv"), []byte("id,qty\n251,1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	time.Sleep(12 * time.Second)
	if n := len(jobs()); n != 3 {
		t.Fatalf("%d runs after the drain ended; a short run must wait the interval", n)
	}
	if _, err := os.Lstat(filepath.Join(outbox, "order-0251.csv")); err != nil {
		t.Fatal("a run collected the new file before it was due", err)
	}

	// Pause, then cancel; neither is the agent's to do.
	for _, action := range []string{"pause", "cancel"} {
		out, err := fx.cli("agent-schedule-"+action, "--agent-schedule-id", scheduleID, "--idempotency-key", action+"-drain")
		var r store.AgentJobScheduleResult
		if err != nil || json.Unmarshal(out, &r) != nil || r.Schedule.Operation != action {
			t.Fatalf("%s: %s %v", action, out, err)
		}
	}
	if s := status(); s.State != "cancelled" || s.Reason != "cancelled" || s.Fires != 3 {
		t.Fatalf("cancelled schedule: %+v", s)
	}
	logs, _ := os.ReadFile(agentLog.Name())
	credential, _ := os.ReadFile(filepath.Join(state, "credential"))
	if len(credential) == 0 || bytes.Contains(logs, credential) {
		t.Fatal("the agent log holds its credential, or the credential is missing")
	}
	t.Logf("drained 250 files in 3 consecutive runs (99+99+52 stored, 1 conflict each) in %s against an hour-long interval; the short run ended the drain", drainTook.Round(time.Second))
}

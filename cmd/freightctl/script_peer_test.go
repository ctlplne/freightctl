//go:build isolationpeer

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/isolation"
)

// The built command runs an approved script in stock Docker: a completed
// run prints its report, writes the output and exits zero; a failed run
// writes nothing and exits non-zero with the report still on stdout.
func TestScriptRunCommandPublishesOnlyCompletedRuns(t *testing.T) {
	ref, err := exec.Command("docker", "image", "inspect", "--format", "{{index .RepoDigests 0}}", "alpine:latest").Output()
	if err != nil {
		t.Fatal("a local alpine image with a repository digest is required")
	}
	dir := t.TempDir()
	root, _ := filepath.Abs("../..")
	binary := filepath.Join(dir, "freightctl")
	build := exec.Command("sh", "scripts/go.sh", "build", "-o", binary, "./cmd/freightctl")
	build.Dir = root
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v %s", err, out)
	}
	run := func(script string) (*isolation.Report, int, string, string) {
		sub := t.TempDir()
		paths := map[string]string{"script": filepath.Join(sub, "s.sh"), "input": filepath.Join(sub, "in"), "approval": filepath.Join(sub, "a.json"), "output": filepath.Join(sub, "out")}
		os.WriteFile(paths["script"], []byte(script), 0o600)
		os.WriteFile(paths["input"], []byte("acme,42\n"), 0o600)
		approval, _ := json.Marshal(isolation.Approval{Schema: 1, Name: "cli", ScriptSHA256: secure.Digest([]byte(script)), Image: strings.TrimSpace(string(ref)),
			Interpreter: "/bin/sh", ApprovedBy: "ops lead", Reason: "process test", Capabilities: isolation.Capabilities{Network: "none"},
			Limits: isolation.Limits{MemoryMiB: 32, CPUs: 0.5, Processes: 16, TimeoutSeconds: 20, ScratchMiB: 4, MaxInputBytes: 1 << 20, MaxOutputBytes: 1 << 20}})
		os.WriteFile(paths["approval"], approval, 0o600)
		cmd := exec.Command(binary, "script-run", "--approval", paths["approval"], "--script", paths["script"], "--input", paths["input"], "--output", paths["output"])
		var out, errOut bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &errOut
		err := cmd.Run()
		code := 0
		if exit, ok := err.(*exec.ExitError); ok {
			code = exit.ExitCode()
		} else if err != nil {
			t.Fatal(err)
		}
		var r isolation.Report
		if json.Unmarshal(out.Bytes(), &r) != nil {
			t.Fatalf("not a report: %s %s", out.Bytes(), errOut.Bytes())
		}
		written, _ := os.ReadFile(paths["output"])
		return &r, code, errOut.String(), string(written)
	}
	if r, code, _, out := run("cut -d, -f2 /in/input\n"); code != 0 || r.State != "completed" || out != "42\n" {
		t.Fatalf("completed: %d %+v %q", code, r, out)
	}
	if r, code, stderr, out := run("echo partial; exit 4\n"); code == 0 || r.State != "failed" || out != "" || !strings.Contains(stderr, "did not complete") {
		t.Fatalf("failed: %d %+v %q %s", code, r, out, stderr)
	}
}

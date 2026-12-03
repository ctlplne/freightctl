package main

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/ctlplne/freightctl/internal/rogue"
)

// The built command, run as its own process over the fixture: findings exit
// non-zero with the report on stdout; a sanctioned-only slice exits zero.
func TestRogueEvaluateCommandReportsAndSignalsByExitStatus(t *testing.T) {
	dir := t.TempDir()
	root, _ := filepath.Abs("../..")
	binary := filepath.Join(dir, "freightctl")
	build := exec.Command("sh", "scripts/go.sh", "build", "-o", binary, "./cmd/freightctl")
	build.Dir = root
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v %s", err, out)
	}
	rule := filepath.Join(root, "internal/rogue/testdata/rule.json")
	run := func(telemetry string, stdin []byte) (*rogue.Report, int, string) {
		cmd := exec.Command(binary, "rogue-evaluate", "--rule", rule, "--telemetry", telemetry)
		cmd.Stdin = bytes.NewReader(stdin)
		var out, errOut bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &errOut
		err := cmd.Run()
		code := 0
		if exit, ok := err.(*exec.ExitError); ok {
			code = exit.ExitCode()
		} else if err != nil {
			t.Fatal(err)
		}
		var r rogue.Report
		if json.Unmarshal(out.Bytes(), &r) != nil {
			t.Fatalf("not a report: %s %s", out.Bytes(), errOut.Bytes())
		}
		return &r, code, errOut.String()
	}
	r, code, stderr := run(filepath.Join(root, "internal/rogue/testdata/conn.log"), nil)
	if code == 0 || r.Result != "findings" || r.FindingCount != 7 || !bytes.Contains([]byte(stderr), []byte("unsanctioned transfers found")) {
		t.Fatalf("fixture: %d %+v %s", code, r, stderr)
	}
	sanctioned := []byte(`{"ts":1,"uid":"Cok","id.orig_h":"10.20.3.7","id.orig_p":1,"id.resp_h":"203.0.113.10","id.resp_p":22,"proto":"tcp","orig_bytes":99999999}` + "\n")
	if r, code, _ := run("-", sanctioned); code != 0 || r.Result != "clean" || r.Sanctioned["acme-sftp"] != 1 {
		t.Fatalf("clean: %d %+v", code, r)
	}
	if r, code, stderr := run("-", append(sanctioned, []byte("garbage\n")...)); code == 0 || r.Result != "incomplete" || !bytes.Contains([]byte(stderr), []byte("telemetry incomplete")) {
		t.Fatalf("incomplete: %d %+v", code, r)
	}
	if _, err := os.Stat(rule); err != nil {
		t.Fatal(err)
	}
}

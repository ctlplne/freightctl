//go:build unix

package isolation

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	secure "github.com/ctlplne/freightctl/internal/crypto"
)

// The sealed script runs as nobody, so on Linux it can open its script and
// its input only if everybody may read them. An operator with umask 077, as
// our guides recommend, must not take that away; the folder around the two
// files stays the operator's alone. Docker Desktop hides a wrong mode, so
// this stand-in for the docker command reports what it is handed.
func TestTheSealedScriptCanReadItsFilesUnderAnyUmask(t *testing.T) {
	dir := t.TempDir()
	docker := filepath.Join(dir, "docker")
	script := []byte("cat /in/input\n")
	for path, data := range map[string]string{
		docker: `#!/bin/sh
[ "$1" = run ] || { echo sha256:present; exit 0; }
while [ $# -gt 0 ]; do
	if [ "$1" = -v ]; then
		file=${2%%:*}
		echo "$(ls -l "$file" | cut -c1-10) in $(ls -ld "$(dirname "$file")" | cut -c1-10)"
	fi
	shift
done
`, filepath.Join(dir, "script"): string(script), filepath.Join(dir, "input"): "in"} {
		if err := os.WriteFile(path, []byte(data), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	raw, _ := json.Marshal(Approval{Schema: 1, Name: "case", ScriptSHA256: secure.Digest(script), Image: "alpine@sha256:" + strings.Repeat("a", 64), Interpreter: "/bin/sh",
		ApprovedBy: "ops lead", Reason: "file modes", Capabilities: Capabilities{Network: "none"},
		Limits: Limits{MemoryMiB: 32, CPUs: 0.5, Processes: 16, TimeoutSeconds: 20, ScratchMiB: 4, MaxInputBytes: 1 << 10, MaxOutputBytes: 1 << 10}})
	approval, raw, err := ParseApproval(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	for _, mask := range []int{0o022, 0o077} {
		output := filepath.Join(dir, "output")
		before := syscall.Umask(mask)
		report, err := Runner{Docker: docker}.Run(context.Background(), approval, raw, filepath.Join(dir, "script"), filepath.Join(dir, "input"), output)
		syscall.Umask(before)
		if err != nil || report.State != "completed" {
			t.Fatalf("umask %03o: %v %+v", mask, err, report)
		}
		got, _ := os.ReadFile(output)
		if want := "-r--r--r-- in drwx------\n"; string(got) != want+want {
			t.Errorf("umask %03o: the runtime is handed\n%s", mask, got)
		}
		os.Remove(output)
	}
}

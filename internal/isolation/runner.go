package isolation

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/protectedfs"
)

var (
	ErrScriptChanged = errors.New("script bytes do not match the approved digest")
	ErrInputTooLarge = errors.New("input exceeds the approved limit")
	ErrImage         = errors.New("approved image is not present locally by digest")
	ErrRuntime       = errors.New("container runtime unavailable")
)

// sealedMode lets the script's user, nobody, read the two files it is given.
// It is set with chmod, because the operator's umask trims the mode a file
// is created with: under umask 077 nobody could read them on Linux. The
// folder around them stays closed to every other user of the machine.
const sealedMode = 0o444

// Report says what ran and what happened. Output is published only when
// State is "completed".
type Report struct {
	State          string `json:"state"`
	Approval       string `json:"approval"`
	ApprovalSHA256 string `json:"approval_sha256"`
	ScriptSHA256   string `json:"script_sha256"`
	Image          string `json:"image"`
	InputSHA256    string `json:"input_sha256"`
	InputBytes     int64  `json:"input_bytes"`
	OutputSHA256   string `json:"output_sha256,omitempty"`
	OutputBytes    int64  `json:"output_bytes"`
	ExitCode       int    `json:"exit_code"`
	Diagnostics    string `json:"diagnostics,omitempty"`
	ElapsedMillis  int64  `json:"elapsed_ms"`
}

// Runner is the container runtime command (the stock docker CLI).
type Runner struct {
	Docker string
}

func (r Runner) docker() string {
	if r.Docker != "" {
		return r.Docker
	}
	return "docker"
}

// boundedBuffer keeps at most limit bytes and records that more arrived.
type boundedBuffer struct {
	buf      bytes.Buffer
	limit    int64
	exceeded bool
	onExceed func()
}

func (b *boundedBuffer) Write(p []byte) (int, error) {
	room := b.limit - int64(b.buf.Len())
	if int64(len(p)) > room {
		if room > 0 {
			b.buf.Write(p[:room])
		}
		if !b.exceeded {
			b.exceeded = true
			if b.onExceed != nil {
				b.onExceed()
			}
		}
		return len(p), nil
	}
	return b.buf.Write(p)
}

func digestFile(path string, max int64) (string, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := secure.NewDigest()
	n, err := io.Copy(h, io.LimitReader(f, max+1))
	if err != nil {
		return "", 0, err
	}
	return fmt.Sprintf("%x", h.Sum(nil)), n, nil
}

// Run checks the script against the approval, runs it over input in an
// isolated container, and writes the output to outputPath (created
// exclusively) only on success. The returned report is meaningful whenever
// err is nil, including for failed runs.
func (r Runner) Run(ctx context.Context, approval *Approval, approvalRaw []byte, scriptPath, inputPath, outputPath string) (*Report, error) {
	scriptPath, err := filepath.Abs(scriptPath)
	if err != nil {
		return nil, err
	}
	inputPath, err = filepath.Abs(inputPath)
	if err != nil {
		return nil, err
	}
	report := &Report{Approval: approval.Name, ApprovalSHA256: secure.Digest(approvalRaw), Image: approval.Image}
	// The script is checked byte for byte before the box is opened. It is
	// copied first so a file swapped after the check cannot be what runs.
	work, err := os.MkdirTemp("", "freightctl-script-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(work)
	script, err := os.ReadFile(scriptPath)
	if err != nil || len(script) > 1<<20 {
		return nil, ErrScriptChanged
	}
	report.ScriptSHA256 = secure.Digest(script)
	if !secure.EqualString(report.ScriptSHA256, approval.ScriptSHA256) {
		return nil, ErrScriptChanged
	}
	staged := filepath.Join(work, "script")
	if err = os.WriteFile(staged, script, 0o600); err != nil {
		return nil, err
	}
	if err = os.Chmod(staged, sealedMode); err != nil {
		return nil, err
	}
	stagedInput := filepath.Join(work, "input")
	if err = copyBounded(inputPath, stagedInput, approval.Limits.MaxInputBytes); err != nil {
		return nil, err
	}
	if report.InputSHA256, report.InputBytes, err = digestFile(stagedInput, approval.Limits.MaxInputBytes); err != nil {
		return nil, err
	}
	// Images are never pulled: an approval names an image already present
	// by digest, so a registry cannot change what runs.
	if out, err := exec.CommandContext(ctx, r.docker(), "image", "inspect", "--format", "{{.Id}}", approval.Image).CombinedOutput(); err != nil {
		if len(out) == 0 {
			return nil, ErrRuntime
		}
		return nil, ErrImage
	}
	l := approval.Limits
	name := "freightctl-script-" + secure.NewID()[:12]
	args := []string{"run", "--rm", "-i", "--name", name, "--pull", "never",
		"--network", "none", "--read-only",
		"--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=" + strconv.Itoa(l.ScratchMiB) + "m",
		"--shm-size", "1m",
		"--memory", strconv.Itoa(l.MemoryMiB) + "m", "--memory-swap", strconv.Itoa(l.MemoryMiB) + "m",
		"--cpus", strconv.FormatFloat(l.CPUs, 'f', 2, 64), "--pids-limit", strconv.Itoa(l.Processes),
		"--user", "65534:65534", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
		"--ulimit", "nofile=256:256", "--log-driver", "none", "--no-healthcheck",
		"-v", staged + ":/approved/script:ro", "-v", stagedInput + ":/in/input:ro",
		"--workdir", "/tmp", "--entrypoint", approval.Interpreter, approval.Image, "/approved/script"}
	args = append(args, approval.Arguments...)
	run, cancel := context.WithTimeout(ctx, time.Duration(l.TimeoutSeconds)*time.Second)
	defer cancel()
	kill := func() { _ = exec.Command(r.docker(), "kill", name).Run() }
	stdout := &boundedBuffer{limit: l.MaxOutputBytes, onExceed: func() { go kill() }}
	stderr := &boundedBuffer{limit: 4096}
	cmd := exec.Command(r.docker(), args...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = nil, stdout, stderr
	started := time.Now()
	if err = cmd.Start(); err != nil {
		return nil, ErrRuntime
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	timedOut := false
	select {
	case err = <-done:
	case <-run.Done():
		timedOut = true
		kill()
		err = <-done
	}
	report.ElapsedMillis = time.Since(started).Milliseconds()
	report.ExitCode = cmd.ProcessState.ExitCode()
	report.Diagnostics = string(bytes.ToValidUTF8(stderr.buf.Bytes(), []byte("?")))
	switch {
	case timedOut:
		report.State = "timed_out"
	case stdout.exceeded:
		report.State = "output_exceeded"
	case report.ExitCode == 137:
		// SIGKILL from the kernel: the memory limit (or the process limit
		// starving the script) ended it.
		report.State = "resource_exceeded"
	case err != nil || report.ExitCode != 0:
		report.State = "failed"
	default:
		report.State = "completed"
	}
	if report.State != "completed" {
		return report, nil
	}
	report.OutputBytes = int64(stdout.buf.Len())
	report.OutputSHA256 = secure.Digest(stdout.buf.Bytes())
	if err = writeExclusive(outputPath, stdout.buf.Bytes()); err != nil {
		return nil, err
	}
	return report, nil
}

func copyBounded(src, dst string, max int64) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	n, err := io.Copy(out, io.LimitReader(in, max+1))
	if err == nil {
		err = os.Chmod(dst, sealedMode)
	}
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if n > max {
		return ErrInputTooLarge
	}
	return nil
}

func writeExclusive(path string, data []byte) error {
	f, err := protectedfs.CreateExclusive(path)
	if err != nil {
		return err
	}
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(path)
	}
	return err
}

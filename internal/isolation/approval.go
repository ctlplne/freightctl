// Package isolation runs operator-approved scripts in a sealed box. Like a
// lab glovebox: the approved script goes in through one hatch, the input
// file through another (read-only), and the only thing that comes out is
// what the script prints. The box has no network cable, its walls cannot be
// written, it runs as nobody with every privilege removed, and it has a
// fixed amount of air (memory, CPU, processes, time). If the script is not
// byte-for-byte the one an operator approved, the box is never opened.
package isolation

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

var ErrApproval = errors.New("invalid script approval")

// Approval is the operator's decision for one exact script. Every right the
// script has is named here; nothing is inherited from the host.
type Approval struct {
	Schema       int          `json:"schema_version"`
	Name         string       `json:"name"`
	ScriptSHA256 string       `json:"script_sha256"`
	Image        string       `json:"image"`
	Interpreter  string       `json:"interpreter"`
	Arguments    []string     `json:"arguments,omitempty"`
	ApprovedBy   string       `json:"approved_by"`
	Reason       string       `json:"reason"`
	Capabilities Capabilities `json:"capabilities"`
	Limits       Limits       `json:"limits"`
}

// Capabilities are the rights beyond computing on the input. This version
// grants none: no network and no writable filesystem besides a small
// non-executable scratch area. Asking for more is refused, not ignored.
type Capabilities struct {
	Network string `json:"network"`
}

type Limits struct {
	MemoryMiB      int     `json:"memory_mib"`
	CPUs           float64 `json:"cpus"`
	Processes      int     `json:"processes"`
	TimeoutSeconds int     `json:"timeout_seconds"`
	ScratchMiB     int     `json:"scratch_mib"`
	MaxInputBytes  int64   `json:"max_input_bytes"`
	MaxOutputBytes int64   `json:"max_output_bytes"`
}

var (
	namePattern        = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	digestPattern      = regexp.MustCompile(`^[0-9a-f]{64}$`)
	imagePattern       = regexp.MustCompile(`^[a-z0-9][a-z0-9._/-]{0,199}@sha256:[0-9a-f]{64}$`)
	interpreterPattern = regexp.MustCompile(`^/[A-Za-z0-9._/-]{1,127}$`)
)

func plainText(s string, max int) bool {
	return utf8.ValidString(s) && s != "" && len(s) <= max && strings.TrimSpace(s) == s && strings.IndexFunc(s, unicode.IsControl) < 0
}

// ParseApproval is strict: unknown fields, an image not pinned by digest, an
// interpreter that is not an absolute path, any capability, or limits out of
// range are refused.
func ParseApproval(r io.Reader) (*Approval, []byte, error) {
	raw, err := io.ReadAll(io.LimitReader(r, 64<<10+1))
	if err != nil || len(raw) > 64<<10 {
		return nil, nil, ErrApproval
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	var a Approval
	if d.Decode(&a) != nil || d.More() {
		return nil, nil, ErrApproval
	}
	l := a.Limits
	if a.Schema != 1 || !namePattern.MatchString(a.Name) || !digestPattern.MatchString(a.ScriptSHA256) || !imagePattern.MatchString(a.Image) ||
		!interpreterPattern.MatchString(a.Interpreter) || strings.Contains(a.Interpreter, "..") || len(a.Arguments) > 16 ||
		!plainText(a.ApprovedBy, 128) || !plainText(a.Reason, 1024) || a.Capabilities.Network != "none" ||
		l.MemoryMiB < 16 || l.MemoryMiB > 2048 || l.CPUs < 0.1 || l.CPUs > 4 || l.Processes < 4 || l.Processes > 512 ||
		l.TimeoutSeconds < 1 || l.TimeoutSeconds > 3600 || l.ScratchMiB < 1 || l.ScratchMiB > 1024 ||
		l.MaxInputBytes < 1 || l.MaxInputBytes > 1<<30 || l.MaxOutputBytes < 1 || l.MaxOutputBytes > 1<<30 {
		return nil, nil, ErrApproval
	}
	for _, arg := range a.Arguments {
		if !utf8.ValidString(arg) || len(arg) > 256 || strings.ContainsRune(arg, 0) {
			return nil, nil, ErrApproval
		}
	}
	return &a, raw, nil
}

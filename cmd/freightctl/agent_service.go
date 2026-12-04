package main

// Running the agent under a service manager (docs/agents.md, "Running as a
// service"). A service manager is the building's caretaker: it starts the
// agent at boot, starts it again when it stops for a reason worth retrying,
// and leaves it stopped when the server has refused it. The agent's exit
// status says which: 75 (EX_TEMPFAIL) after it installed a signed release,
// "start me again, the new program is in place"; 78 (EX_CONFIG) when the
// server refused its credentials, "starting me again cannot help"; any other
// failure, such as a crash or a kill, is retried after a pause.
//
// The caretaker always starts <state-dir>/current, never a fixed program
// path, so an installed release takes effect at the next start. agent-enroll
// seeds release 0 (a private copy of the enrolling program) so that `current`
// exists before the first signed update.

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"
)

// agentProgramName is the file name of every installed agent program.
func agentProgramName() string {
	if runtime.GOOS == "windows" {
		return "freightctl.exe"
	}
	return "freightctl"
}

// seedAgentRelease copies the running program into releases/0 and points
// `current` at it, unless `current` already exists. Release 0 has no record
// in release.json, so every signed release (1 and up) is newer.
func seedAgentRelease(stateDir string) error {
	link := filepath.Join(stateDir, agentCurrentName)
	if _, err := os.Lstat(link); err == nil {
		return nil
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	src, err := os.Open(self)
	if err != nil {
		return err
	}
	defer src.Close()
	if info, err := src.Stat(); err != nil || !info.Mode().IsRegular() {
		return errors.New("the running program is not a regular file; cannot seed release 0")
	}
	staging := filepath.Join(stateDir, agentReleasesDir, "0")
	for _, dir := range []string{filepath.Join(stateDir, agentReleasesDir), staging} {
		if err = os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
			return err
		}
	}
	name := agentProgramName()
	partial := filepath.Join(staging, "."+name+".partial")
	os.Remove(partial)
	out, err := os.OpenFile(partial, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o700)
	if err != nil {
		return err
	}
	defer os.Remove(partial)
	if _, err = io.Copy(out, src); err == nil {
		err = out.Sync()
	}
	if closeErr := out.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err = os.Rename(partial, filepath.Join(staging, name)); err != nil {
		return err
	}
	if err = syncDir(staging); err != nil {
		return err
	}
	temp := filepath.Join(stateDir, "."+agentCurrentName+".seed")
	os.Remove(temp)
	if err = os.Symlink(filepath.Join(agentReleasesDir, "0", name), temp); err != nil {
		return err
	}
	if err = os.Rename(temp, link); err != nil {
		os.Remove(temp)
		return err
	}
	return syncDir(stateDir)
}

var serviceUser = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)

// unitPath accepts an absolute, clean path that a systemd unit can carry
// inside double quotes without any of systemd's expansions: no quotes,
// backslashes, % specifiers, $ variables or control characters.
func unitPath(p string) bool {
	if !filepath.IsAbs(p) || filepath.Clean(p) != p || len(p) > 1024 || !strings.HasPrefix(p, "/") {
		return false
	}
	for _, c := range p {
		if c < 0x20 || c == 0x7f || strings.ContainsRune("\"'\\%$`;", c) {
			return false
		}
	}
	return true
}

// agentServiceFolders parses name=path pairs without requiring the paths
// to exist on the machine writing the unit.
type agentServiceFolders map[string]string

func (f agentServiceFolders) String() string { return "" }
func (f agentServiceFolders) Set(value string) error {
	name, dir, ok := strings.Cut(value, "=")
	if !ok || !agentFolderName(name) || !unitPath(dir) || f[name] != "" {
		return errors.New("--folder takes name=absolute-path; names are lowercase letters, digits and dashes, used once; paths may not hold quotes, backslashes, %, $, ` or ;")
	}
	f[name] = dir
	return nil
}

type agentServiceOptions struct {
	Manager  string
	StateDir string
	User     string
	Folders  map[string]string
	Interval time.Duration
	MaxFile  int64
}

// systemdUnit writes a hardened unit. The sandbox leaves the agent able to
// write only its state directory and the folders its operator named, and
// to reach the network over IP; everything else on the host is read-only
// or invisible.
func systemdUnit(o agentServiceOptions) (string, error) {
	if !unitPath(o.StateDir) || !serviceUser.MatchString(o.User) || o.User == "root" || o.Interval < 5*time.Second || o.Interval > 5*time.Minute ||
		o.Interval%time.Second != 0 || o.MaxFile < 1 {
		return "", errors.New("agent-service needs an absolute --state-dir, a non-root --user, an --interval of whole seconds from 5s to 5m and a positive --max-file-bytes")
	}
	names := make([]string, 0, len(o.Folders))
	for name, dir := range o.Folders {
		if dir == o.StateDir || strings.HasPrefix(dir, o.StateDir+"/") || strings.HasPrefix(o.StateDir, dir+"/") {
			return "", fmt.Errorf("--folder %s overlaps the state directory; keep credentials apart from exchanged files", name)
		}
		names = append(names, name)
	}
	slices.Sort(names)
	quote := func(s string) string { return `"` + s + `"` }
	exec := []string{quote(o.StateDir + "/" + agentCurrentName), "agent", "--state-dir", quote(o.StateDir), "--interval", strconv.Itoa(int(o.Interval.Seconds())) + "s",
		"--max-file-bytes", strconv.FormatInt(o.MaxFile, 10)}
	writable := []string{quote(o.StateDir)}
	for _, name := range names {
		exec = append(exec, "--folder", quote(name+"="+o.Folders[name]))
		writable = append(writable, quote(o.Folders[name]))
	}
	var b strings.Builder
	fmt.Fprintf(&b, `# freightctl remote agent, written by freightctl agent-service.
# Exit 75: a signed release was installed, start <state-dir>/current again.
# Exit 78: the server refused this agent (revoked); do not restart.
[Unit]
Description=freightctl remote agent (%s)
Documentation=https://github.com/ctlplne/freightctl/blob/main/docs/agents.md
Wants=network-online.target
After=network-online.target
StartLimitIntervalSec=300
StartLimitBurst=10

[Service]
Type=exec
User=%s
ExecStart=%s
Restart=on-failure
RestartForceExitStatus=75
RestartPreventExitStatus=78
RestartSec=5s
KillSignal=SIGTERM
TimeoutStopSec=30s
UMask=0077
NoNewPrivileges=yes
CapabilityBoundingSet=
AmbientCapabilities=
ProtectSystem=strict
ProtectHome=read-only
ReadWritePaths=%s
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
ProtectProc=invisible
ProcSubset=pid
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
RemoveIPC=yes
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallFilter=~@privileged @resources
SystemCallErrorNumber=EPERM

[Install]
WantedBy=multi-user.target
`, filepath.Base(o.StateDir), o.User, strings.Join(exec, " "), strings.Join(writable, " "))
	return b.String(), nil
}

func runAgentService(args []string, stdout, stderr io.Writer) error {
	f := flag.NewFlagSet("agent-service", flag.ContinueOnError)
	f.SetOutput(stderr)
	manager := f.String("manager", "systemd", "service manager the definition is for: systemd")
	stateDir := f.String("state-dir", "", "the agent's state directory, as agent-enroll made it")
	user := f.String("user", "", "the account the agent runs as; it owns the state directory")
	interval := f.Duration("interval", 30*time.Second, "check-in interval, 5s to 5m")
	maxFile := f.Int64("max-file-bytes", 1<<30, "largest file a deliver job writes")
	output := f.String("output", "", "new file for the definition (default: standard output)")
	folders := agentServiceFolders{}
	f.Var(folders, "folder", "name=absolute-path of a local folder jobs may use; repeat for each folder")
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() != 0 || *manager != "systemd" {
		return errors.New("agent-service writes --manager systemd definitions")
	}
	// The definition starts <state-dir>/current: refuse to write one that
	// cannot start.
	if *stateDir != "" {
		if _, err := os.Lstat(filepath.Join(*stateDir, agentCurrentName)); err != nil {
			return errors.New("the state directory has no current release; run agent-enroll (which installs release 0) first")
		}
	}
	unit, err := systemdUnit(agentServiceOptions{Manager: *manager, StateDir: *stateDir, User: *user, Folders: folders, Interval: *interval, MaxFile: *maxFile})
	if err != nil {
		return err
	}
	if *output == "" {
		_, err = io.WriteString(stdout, unit)
		return err
	}
	out, err := os.OpenFile(*output, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	if _, err = io.WriteString(out, unit); err == nil {
		err = out.Sync()
	}
	if closeErr := out.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		os.Remove(*output)
		return err
	}
	return syncDir(filepath.Dir(*output))
}

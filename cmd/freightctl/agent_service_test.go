package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAgentServiceUnitIsHardenedAndRefusesInjection(t *testing.T) {
	base := agentServiceOptions{Manager: "systemd", StateDir: "/var/lib/freightctl-agent", User: "freightctl-agent",
		Folders: map[string]string{"outbox": "/srv/exchange/out box", "inbox": "/srv/exchange/inbox"}, Interval: 30 * time.Second, MaxFile: 1 << 30}
	unit, err := systemdUnit(base)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"\nUser=freightctl-agent\n",
		`ExecStart="/var/lib/freightctl-agent/current" agent --state-dir "/var/lib/freightctl-agent" --interval 30s --max-file-bytes 1073741824 --folder "inbox=/srv/exchange/inbox" --folder "outbox=/srv/exchange/out box"` + "\n",
		"\nRestart=on-failure\nRestartForceExitStatus=75\nRestartPreventExitStatus=78\n",
		`ReadWritePaths="/var/lib/freightctl-agent" "/srv/exchange/inbox" "/srv/exchange/out box"` + "\n",
		"\nProtectSystem=strict\n", "\nNoNewPrivileges=yes\n", "\nCapabilityBoundingSet=\n", "\nUMask=0077\n",
	} {
		if !strings.Contains(unit, want) {
			t.Fatalf("unit lacks %q:\n%s", want, unit)
		}
	}
	if strings.Count(unit, "\nExecStart=") != 1 || strings.Contains(unit, "%") {
		t.Fatal("one ExecStart and no specifiers expected")
	}
	for name, bad := range map[string]func(*agentServiceOptions){
		"relative state":        func(o *agentServiceOptions) { o.StateDir = "state" },
		"unclean state":         func(o *agentServiceOptions) { o.StateDir = "/var/lib/../tmp" },
		"specifier in state":    func(o *agentServiceOptions) { o.StateDir = "/var/lib/%h" },
		"variable in state":     func(o *agentServiceOptions) { o.StateDir = "/var/lib/$HOME" },
		"newline in state":      func(o *agentServiceOptions) { o.StateDir = "/var/lib/a\nExecStartPre=/bin/sh" },
		"quote in state":        func(o *agentServiceOptions) { o.StateDir = `/var/lib/a" --x "` },
		"root user":             func(o *agentServiceOptions) { o.User = "root" },
		"bad user":              func(o *agentServiceOptions) { o.User = "Agent User" },
		"folder inside state":   func(o *agentServiceOptions) { o.Folders = map[string]string{"x": "/var/lib/freightctl-agent/x"} },
		"state inside folder":   func(o *agentServiceOptions) { o.Folders = map[string]string{"x": "/var/lib"} },
		"folder equals state":   func(o *agentServiceOptions) { o.Folders = map[string]string{"x": "/var/lib/freightctl-agent"} },
		"short interval":        func(o *agentServiceOptions) { o.Interval = 4 * time.Second },
		"fractional interval":   func(o *agentServiceOptions) { o.Interval = 5500 * time.Millisecond },
		"non-positive max file": func(o *agentServiceOptions) { o.MaxFile = 0 },
	} {
		o := base
		bad(&o)
		if _, err := systemdUnit(o); err == nil {
			t.Fatal("wrote a unit with", name)
		}
	}
	folders := agentServiceFolders{}
	for _, value := range []string{"out=/a%b", "out=/a$b", "out=rel", "out=/a\\b", "Out=/a", "out=/a;b", "out=/a/../b"} {
		if folders.Set(value) == nil {
			t.Fatal("accepted folder", value)
		}
	}
	if folders.Set("out=/srv/out") != nil || folders.Set("out=/srv/other") == nil {
		t.Fatal("folder names are used once")
	}
}

func TestAgentEnrollSeedsReleaseZero(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := seedAgentRelease(dir); err != nil {
		t.Fatal(err)
	}
	target, err := os.Readlink(filepath.Join(dir, agentCurrentName))
	if err != nil || target != filepath.Join(agentReleasesDir, "0", agentProgramName()) {
		t.Fatal("current", target, err)
	}
	self, _ := os.Executable()
	want, _ := os.ReadFile(self)
	got, err := os.ReadFile(filepath.Join(dir, agentCurrentName))
	if err != nil || !bytes.Equal(got, want) {
		t.Fatal("release 0 is not a copy of the enrolling program", err)
	}
	info, err := os.Stat(filepath.Join(dir, agentCurrentName))
	if err != nil || info.Mode().Perm() != 0o700 {
		t.Fatal("release 0 mode", info.Mode(), err)
	}
	if r, err := readInstalled(dir); err != nil || r.Release != 0 {
		t.Fatal("release 0 must leave no record", r, err)
	}
	// An existing current (a later release) is never replaced.
	if err := os.Remove(filepath.Join(dir, agentCurrentName)); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(agentReleasesDir, "4", agentProgramName()), filepath.Join(dir, agentCurrentName)); err != nil {
		t.Fatal(err)
	}
	if err := seedAgentRelease(dir); err != nil {
		t.Fatal(err)
	}
	if target, _ := os.Readlink(filepath.Join(dir, agentCurrentName)); target != filepath.Join(agentReleasesDir, "4", agentProgramName()) {
		t.Fatal("seeding replaced a later release", target)
	}
}

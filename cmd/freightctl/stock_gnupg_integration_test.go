//go:build integration

package main

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
)

// stockGnuPGDecrypt has the independent GnuPG fixture's recipient open
// cipher with its own private key, the way the partner would: through the
// fixture's pinned container image, or on macOS through the native GnuPG
// the fixture was made with. It returns the plain bytes and GnuPG's status
// lines, which name the cipher and whether the integrity check passed.
func stockGnuPGDecrypt(t *testing.T, pgpDir, recipient string, cipher []byte) ([]byte, string) {
	t.Helper()
	var fixture struct {
		Image       string `json:"peer_image"`
		Backend     string `json:"peer_backend"`
		Acquisition struct {
			SHA256 string `json:"sha256"`
		} `json:"native_acquisition_manifest"`
	}
	raw, err := os.ReadFile(filepath.Join(pgpDir, "manifest.json"))
	if err != nil || json.Unmarshal(raw, &fixture) != nil {
		t.Fatal("GnuPG fixture manifest", err)
	}
	work := t.TempDir()
	if err = os.WriteFile(filepath.Join(work, "cipher.pgp"), cipher, 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var command *exec.Cmd
	if fixture.Backend == "native-macos" {
		config := os.Getenv("FREIGHTCTL_GNUPG_NATIVE_CONFIG")
		if config == "" {
			t.Fatal("the native fixture requires its explicit protected runtime manifest")
		}
		metadata, err := os.ReadFile(config)
		if err != nil || secure.Digest(metadata) != fixture.Acquisition.SHA256 {
			t.Fatal("native peer acquisition differs from the fixture")
		}
		command = exec.CommandContext(ctx, "python3", "../../scripts/pgp-native-peer.py", "--config", config, "--metrics", filepath.Join(work, "native-peer-metrics.json"),
			"decrypt", "--key", filepath.Join(pgpDir, recipient+"-private.gpg"), "--cipher", filepath.Join(work, "cipher.pgp"), "--output", filepath.Join(work, "plain"))
	} else {
		command = exec.CommandContext(ctx, "docker", "run", "--rm", "--network=none", "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges", "--memory=128m",
			"--cpus=1", "--pids-limit=32", "--tmpfs", "/tmp:rw,noexec,nosuid,size=32m", "--user", strconv.Itoa(os.Getuid())+":"+strconv.Itoa(os.Getgid()),
			"-v", pgpDir+":/fixture:ro", "-v", work+":/result", fixture.Image, "/bin/sh", "-ec",
			"mkdir -m 700 /tmp/recipient; : > /tmp/recipient/common.conf; gpg --homedir /tmp/recipient --batch --import /fixture/"+recipient+
				"-private.gpg; gpg --homedir /tmp/recipient --batch --status-fd 2 --output /result/plain --decrypt /result/cipher.pgp")
	}
	output, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("independent GnuPG recipient: %v: %s", err, output)
	}
	plain, err := os.ReadFile(filepath.Join(work, "plain"))
	if err != nil {
		t.Fatal(err)
	}
	return plain, string(output)
}

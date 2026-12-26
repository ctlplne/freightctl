package crypto

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Stock ssh-keygen writes the same key in both forms, and both give the same key.
func TestAPublicKeyAsPuTTYSavesIt(t *testing.T) {
	file := filepath.Join(t.TempDir(), "key")
	if out, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "anna@laptop", "-f", file).CombinedOutput(); err != nil {
		t.Fatal(err, string(out))
	}
	block, err := exec.Command("ssh-keygen", "-e", "-m", "RFC4716", "-f", file+".pub").Output()
	if err != nil {
		t.Fatal(err)
	}
	line, err := os.ReadFile(file + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	want, err := ParseSSHAuthorizedKey(line)
	if err != nil {
		t.Fatal(err)
	}
	for name, text := range map[string]string{"as it is": string(block), "with the line ends of Windows": strings.ReplaceAll(string(block), "\n", "\r\n"),
		"with a long comment": strings.Replace(string(block), "Comment: ", "Subject: a long \\\nstory of two lines\nComment: ", 1)} {
		got, err := ParseSSHAuthorizedKey([]byte(text))
		if err != nil || got.Fingerprint != want.Fingerprint {
			t.Errorf("%s: %v %v", name, got.Fingerprint, err)
		}
	}
	if err = os.WriteFile(file+".putty", block, 0o600); err != nil {
		t.Fatal(err)
	}
	if got, comment, err := ReadSSHPublicComment(file + ".putty"); err != nil || got.Fingerprint != want.Fingerprint || !strings.Contains(comment, "ED25519") {
		t.Error("what ssh-keygen says beside the key in this form:", err)
	}
	if _, comment, err := ReadSSHPublicComment(file + ".pub"); err != nil || comment != "anna@laptop" {
		t.Error(comment, err)
	}
	for name, text := range map[string]string{"cut off": strings.Replace(string(block), "---- END SSH2 PUBLIC KEY ----", "", 1), "of two keys": string(block) + string(block), "with nothing in it": "---- BEGIN SSH2 PUBLIC KEY ----\n---- END SSH2 PUBLIC KEY ----"} {
		if got, err := ParseSSHAuthorizedKey([]byte(text)); err == nil {
			t.Errorf("a block %s: %v", name, got.Fingerprint)
		}
	}
}

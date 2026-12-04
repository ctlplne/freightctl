package crypto

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAgentReleaseSignVerifyAndRefusals(t *testing.T) {
	root := t.TempDir()
	key, pub := filepath.Join(root, "release.key"), filepath.Join(root, "release.pub")
	otherKey, otherPub := filepath.Join(root, "other.key"), filepath.Join(root, "other.pub")
	if err := GenerateAuditIdentity(key, pub); err != nil {
		t.Fatal(err)
	}
	if err := GenerateAuditIdentity(otherKey, otherPub); err != nil {
		t.Fatal(err)
	}
	pinned, err := os.ReadFile(pub)
	if err != nil {
		t.Fatal(err)
	}
	release := AgentRelease{Release: 2, Version: "v2.0.0", Platform: "linux/amd64", File: "freightctl", SHA256: strings.Repeat("ab", 32), Size: 1234}
	signed, err := SignAgentRelease(key, release)
	if err != nil {
		t.Fatal(err)
	}
	data, _ := json.Marshal(signed)
	got, err := VerifyAgentRelease(pinned, data)
	if err != nil || got.Release != 2 || got.Format != AgentReleaseFormat || got.SHA256 != release.SHA256 {
		t.Fatal("verify", got, err)
	}

	other, err := SignAgentRelease(otherKey, release)
	if err != nil {
		t.Fatal(err)
	}
	otherData, _ := json.Marshal(other)
	if _, err = VerifyAgentRelease(pinned, otherData); !errors.Is(err, ErrAgentReleaseKey) {
		t.Fatal("another key accepted", err)
	}
	// Another key's signature presented under the pinned fingerprint.
	other.KeyFingerprint = signed.KeyFingerprint
	otherData, _ = json.Marshal(other)
	if _, err = VerifyAgentRelease(pinned, otherData); !errors.Is(err, ErrAgentReleaseSignature) {
		t.Fatal("forged signature accepted", err)
	}
	// One changed payload byte: release 2 claimed as 9.
	tampered := *signed
	tampered.Payload = []byte(strings.Replace(string(signed.Payload), `"release":2`, `"release":9`, 1))
	tamperedData, _ := json.Marshal(tampered)
	if _, err = VerifyAgentRelease(pinned, tamperedData); !errors.Is(err, ErrAgentReleaseSignature) {
		t.Fatal("tampered payload accepted", err)
	}
	for name, body := range map[string][]byte{
		"trailing": append(append([]byte{}, data...), []byte(` {}`)...),
		"unknown":  []byte(strings.Replace(string(data), `{`, `{"extra":1,`, 1)),
		"large":    []byte(strings.Repeat(" ", MaxSignedAgentRelease+1)),
		"empty":    []byte(`{}`),
	} {
		if _, err = VerifyAgentRelease(pinned, body); !errors.Is(err, ErrAgentReleaseManifest) {
			t.Fatal(name, err)
		}
	}
	if _, err = VerifyAgentRelease([]byte("not a key"), data); !errors.Is(err, ErrAgentReleaseKey) {
		t.Fatal("bad pinned key", err)
	}
	for name, bad := range map[string]AgentRelease{
		"zero release":   {Release: 0, Version: "v", Platform: "linux/amd64", File: "f", SHA256: release.SHA256, Size: 1},
		"path file":      {Release: 1, Version: "v", Platform: "linux/amd64", File: "../f", SHA256: release.SHA256, Size: 1},
		"dot file":       {Release: 1, Version: "v", Platform: "linux/amd64", File: ".f", SHA256: release.SHA256, Size: 1},
		"platform":       {Release: 1, Version: "v", Platform: "linux", File: "f", SHA256: release.SHA256, Size: 1},
		"digest":         {Release: 1, Version: "v", Platform: "linux/amd64", File: "f", SHA256: "AB", Size: 1},
		"size":           {Release: 1, Version: "v", Platform: "linux/amd64", File: "f", SHA256: release.SHA256, Size: MaxAgentReleaseSize + 1},
		"version spaces": {Release: 1, Version: "v 1", Platform: "linux/amd64", File: "f", SHA256: release.SHA256, Size: 1},
	} {
		if _, err = SignAgentRelease(key, bad); !errors.Is(err, ErrAgentReleaseManifest) {
			t.Fatal(name, err)
		}
	}
}

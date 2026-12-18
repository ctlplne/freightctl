package main

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	secure "github.com/ctlplne/freightctl/internal/crypto"
)

// rewriteBundle copies a bundle, letting change rewrite one entry's bytes,
// as someone tampering with it after it left the operator would.
func rewriteBundle(t *testing.T, from, to string, change func(name string, data []byte) []byte) {
	t.Helper()
	entries := readBundle(t, from)
	r, err := zip.OpenReader(from)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	var out bytes.Buffer
	w := zip.NewWriter(&out)
	for _, f := range r.File {
		fw, err := w.Create(f.Name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = fw.Write(change(f.Name, entries[f.Name])); err != nil {
			t.Fatal(err)
		}
	}
	if err = w.Close(); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(to, out.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
}

// A signed bundle carries the Ed25519 signature of its manifest's exact
// bytes and the signer's key. The receiver checks it with a key it already
// trusts, through freightctl or stock OpenSSL; any changed entry, a changed
// manifest, an added entry or another signer is refused.
func TestSignedSupportBundleVerifiesWithTheTrustedKeyOnly(t *testing.T) {
	dir := t.TempDir()
	privateKey, publicKey := filepath.Join(dir, "support.key"), filepath.Join(dir, "support.pub")
	if err := secure.GenerateAuditIdentity(privateKey, publicKey); err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(dir, "serve.log")
	if err := os.WriteFile(logPath, []byte(`{"level":"INFO","msg":"serving"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	output := filepath.Join(dir, "bundle.zip")
	var stdout, stderr bytes.Buffer
	if err := runSupportBundle([]string{"-output", output, "-log-file", logPath, "-dsn-file", "", "-signing-key-file", privateKey}, &stdout, &stderr); err != nil {
		t.Fatal(err, stderr.String())
	}
	var made map[string]any
	if json.Unmarshal(stdout.Bytes(), &made) != nil || made["signed"] != true || made["signer_key_sha256_der"] == "" {
		t.Fatalf("summary: %s", stdout.String())
	}
	entries := readBundle(t, output)
	var manifest supportManifest
	if json.Unmarshal(entries["manifest.json"], &manifest) != nil || manifest.Format != secure.SupportBundleFormat || len(entries["manifest.sig"]) != 64 {
		t.Fatal("signed bundle lacks its format, manifest or signature")
	}
	verify := func(input, key string) error {
		stdout.Reset()
		stderr.Reset()
		return runSupportBundleVerify([]string{"-input", input, "-public-key-file", key}, &stdout, &stderr)
	}
	if err := verify(output, publicKey); err != nil || !strings.Contains(stdout.String(), `"verified":true`) || !strings.Contains(stdout.String(), made["signer_key_sha256_der"].(string)) {
		t.Fatalf("the signed bundle did not verify with its trusted key: %v %s", err, stdout.String())
	}
	// Stock OpenSSL, given only the trusted key, verifies the same bytes.
	if err := os.WriteFile(filepath.Join(dir, "manifest.json"), entries["manifest.json"], 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "manifest.sig"), entries["manifest.sig"], 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("openssl", "pkeyutl", "-verify", "-pubin", "-inkey", publicKey, "-rawin", "-in", filepath.Join(dir, "manifest.json"),
		"-sigfile", filepath.Join(dir, "manifest.sig")).CombinedOutput(); err != nil || !strings.Contains(string(out), "Signature Verified Successfully") {
		t.Fatalf("stock openssl: %v %s", err, out)
	}
	otherKey, otherPublic := filepath.Join(dir, "other.key"), filepath.Join(dir, "other.pub")
	if err := secure.GenerateAuditIdentity(otherKey, otherPublic); err != nil {
		t.Fatal(err)
	}
	if err := verify(output, otherPublic); err == nil {
		t.Fatal("a bundle verified with a key that did not sign it")
	}
	for name, change := range map[string]func(string, []byte) []byte{
		"changed log": func(n string, b []byte) []byte {
			if n == "logs/01-serve.log" {
				return append(bytes.Clone(b), "forged line\n"...)
			}
			return b
		},
		"changed manifest": func(n string, b []byte) []byte {
			if n == "manifest.json" {
				return bytes.Replace(b, []byte(`"schema": 1`), []byte(`"schema": 1 `), 1)
			}
			return b
		},
		"re-signed by another key": func(n string, b []byte) []byte {
			if n == "signer-public.pem" {
				other, _ := os.ReadFile(otherPublic)
				return other
			}
			return b
		},
	} {
		tampered := filepath.Join(dir, strings.ReplaceAll(name, " ", "-")+".zip")
		rewriteBundle(t, output, tampered, change)
		if err := verify(tampered, publicKey); err == nil {
			t.Errorf("%s verified", name)
		}
	}
	// An entry the signed manifest does not list is refused too.
	added := filepath.Join(dir, "added.zip")
	rewriteBundle(t, output, added, func(n string, b []byte) []byte { return b })
	z, _ := os.ReadFile(added)
	zr, err := zip.NewReader(bytes.NewReader(z), int64(len(z)))
	if err != nil {
		t.Fatal(err)
	}
	var grown bytes.Buffer
	zw := zip.NewWriter(&grown)
	for _, f := range zr.File {
		if err = zw.Copy(f); err != nil {
			t.Fatal(err)
		}
	}
	extra, _ := zw.Create("logs/02-unlisted.log")
	extra.Write([]byte("slipped in\n"))
	zw.Close()
	os.WriteFile(added, grown.Bytes(), 0o600)
	if err := verify(added, publicKey); err == nil {
		t.Fatal("a bundle with an unlisted entry verified")
	}
	// An unsigned bundle says so rather than passing.
	unsigned := filepath.Join(dir, "unsigned.zip")
	if err := runSupportBundle([]string{"-output", unsigned, "-dsn-file", ""}, &stdout, &stderr); err != nil {
		t.Fatal(err)
	}
	if err := verify(unsigned, publicKey); err == nil || !strings.Contains(err.Error(), "not signed") {
		t.Fatalf("an unsigned bundle: %v", err)
	}
}

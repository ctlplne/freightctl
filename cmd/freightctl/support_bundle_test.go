package main

import (
	"archive/zip"
	"bytes"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
)

func readBundle(t *testing.T, path string) map[string][]byte {
	t.Helper()
	z, err := zip.OpenReader(path)
	if err != nil {
		t.Fatal(err)
	}
	defer z.Close()
	out := map[string][]byte{}
	for _, f := range z.File {
		r, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		b, err := io.ReadAll(r)
		r.Close()
		if err != nil {
			t.Fatal(err)
		}
		out[f.Name] = b
	}
	return out
}

// TestSupportBundleRedactsLogsRecordsFactsAndNeverOverwrites builds a bundle
// from a log holding planted secrets, a private key block and a very long
// line, with a real custody directory and no database, and checks every
// entry against the manifest's digests.
func TestSupportBundleRedactsLogsRecordsFactsAndNeverOverwrites(t *testing.T) {
	dir := t.TempDir()
	store := filepath.Join(dir, "custody")
	disk, err := custody.Open(store)
	if err != nil {
		t.Fatal(err)
	}
	disk.Close()
	credential := strings.Repeat("ab", 32)
	digest := secure.Digest([]byte("published file"))
	var log bytes.Buffer
	log.WriteString(`{"time":"2026-12-18T10:00:00Z","level":"INFO","msg":"serving","listen":"127.0.0.1:28446"}` + "\n")
	log.WriteString(`{"time":"2026-12-18T10:00:01Z","level":"WARN","msg":"refused","authorization":"Bearer ` + credential + `","sha256":"` + digest + `"}` + "\n")
	log.WriteString("time=2026-12-18T10:00:02Z level=ERROR msg=reconnect dsn=\"postgres://freightctl:hunter2@db/freightctl\"\n")
	// Assembled at run time so the source holds no private-key-shaped literal.
	marker := "PRIVATE " + "KEY-----"
	log.WriteString("-----BEGIN " + marker + "\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQ\n-----END " + marker + "\n")
	log.WriteString("note from dana@supplier.example\n")
	log.WriteString("long " + strings.Repeat("x", 1<<20+10) + "\n")
	log.WriteString(`{"time":"2026-12-18T10:00:03Z","level":"INFO","msg":"published","sha256":"` + digest + `"}`) // no final newline
	logPath := filepath.Join(dir, "serve.log")
	if err = os.WriteFile(logPath, log.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	output := filepath.Join(dir, "bundle.zip")
	var stdout, stderr bytes.Buffer
	if err = runSupportBundle([]string{"-output", output, "-log-file", logPath, "-dsn-file", "", "-storage", store}, &stdout, &stderr); err != nil {
		t.Fatal(err, stderr.String())
	}
	if info, err := os.Stat(output); err != nil || info.Mode().Perm()&0o077 != 0 {
		t.Fatal("the bundle is readable by others", err)
	}
	entries := readBundle(t, output)
	for _, name := range []string{"README.txt", "system.json", "logs/01-serve.log", "manifest.json"} {
		if _, ok := entries[name]; !ok {
			t.Fatalf("missing %s in %v", name, len(entries))
		}
	}
	var manifest supportManifest
	if err = json.Unmarshal(entries["manifest.json"], &manifest); err != nil || len(manifest.Entries) != 3 || len(manifest.Logs) != 1 {
		t.Fatalf("manifest: %s", entries["manifest.json"])
	}
	for _, e := range manifest.Entries {
		d := secure.NewDigest()
		d.Write(entries[e.Name])
		if hex.EncodeToString(d.Sum(nil)) != e.SHA256 || int64(len(entries[e.Name])) != e.Bytes {
			t.Fatalf("%s does not match its manifest digest", e.Name)
		}
	}
	got := manifest.Logs[0]
	if got.Lines != 7 || got.Dropped != 2 || got.LongLines != 1 || got.Truncated || got.Redactions["secret_field"] != 2 || got.Redactions["private_key"] != 1 || got.Redactions["email_address"] != 1 {
		t.Fatalf("log summary: %+v", got)
	}
	all := string(bytes.Join([][]byte{entries["system.json"], entries["logs/01-serve.log"], entries["manifest.json"], stdout.Bytes()}, nil))
	for _, secret := range []string{credential, "hunter2", "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQ", "dana@supplier.example"} {
		if strings.Contains(all, secret) {
			t.Fatalf("%q left the machine", secret)
		}
	}
	if !strings.Contains(string(entries["logs/01-serve.log"]), digest) || !strings.Contains(string(entries["logs/01-serve.log"]), "[line shortened]") {
		t.Fatal("the log lost its digests or its shortening marker")
	}
	var system supportSystem
	if err = json.Unmarshal(entries["system.json"], &system); err != nil || system.Database != nil || system.Custody == nil || system.Custody.Error != "" ||
		system.Custody.FreeBytes <= 0 || system.Custody.SizeBytes < system.Custody.FreeBytes || system.Freightctl.Schema < 150 {
		t.Fatalf("system: %s", entries["system.json"])
	}
	if err = runSupportBundle([]string{"-output", output, "-log-file", logPath, "-dsn-file", ""}, io.Discard, io.Discard); err == nil {
		t.Fatal("a bundle overwrote an existing file")
	}

	// Reading only the end of a log starts at a whole line.
	tail := filepath.Join(dir, "tail.zip")
	if err = runSupportBundle([]string{"-output", tail, "-log-file", logPath, "-dsn-file", "", "-max-log-bytes", "1024"}, io.Discard, io.Discard); err != nil {
		t.Fatal(err)
	}
	entries = readBundle(t, tail)
	if err = json.Unmarshal(entries["manifest.json"], &manifest); err != nil || !manifest.Logs[0].Truncated || manifest.Logs[0].Lines != 1 ||
		!strings.HasPrefix(string(entries["logs/01-serve.log"]), `{"time":"2026-12-18T10:00:03Z"`) {
		t.Fatalf("tail: %+v %q", manifest.Logs[0], entries["logs/01-serve.log"])
	}
	if err = runSupportBundle([]string{"-output", filepath.Join(dir, "dir.zip"), "-log-file", dir, "-dsn-file", ""}, io.Discard, io.Discard); err == nil {
		t.Fatal("a directory was read as a log")
	}
	if matches, _ := filepath.Glob(filepath.Join(dir, ".freightctl-bundle-*")); len(matches) != 0 {
		t.Fatal("a refused bundle left its staging file", matches)
	}
}

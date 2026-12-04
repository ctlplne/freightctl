package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"
)

// A check-in carries the last error, and the server refuses a report whose
// error text is over 256 bytes or holds control characters. A long network
// error must not turn every later check-in into a refusal.
func TestAgentErrorTextFitsTheReport(t *testing.T) {
	long := errors.New("Post \"https://agents.example/" + strings.Repeat("é", 300) + "\":\n\tdial tcp: connection refused")
	for _, err := range []error{long, errors.New("short"), errors.New("tab\there")} {
		text := agentErrorText(err)
		if len(text) > 256 || !utf8.ValidString(text) || strings.IndexFunc(text, unicode.IsControl) >= 0 || text == "" {
			t.Fatalf("%q", text)
		}
	}
	if agentErrorText(errors.New("short")) != "short" {
		t.Fatal("a short error was changed")
	}
}

// The operator's --folder list takes only plain names and absolute
// directories, each name once.
func TestAgentFolderFlag(t *testing.T) {
	dir := t.TempDir()
	f := agentFolders{}
	if err := f.Set("outbox=" + dir); err != nil || f["outbox"] != dir {
		t.Fatal(err)
	}
	for _, bad := range []string{"outbox=" + dir, "Out=" + dir, "../x=" + dir, "inbox=relative", "inbox=" + filepath.Join(dir, "missing"), "inbox"} {
		if f.Set(bad) == nil {
			t.Fatal("accepted", bad)
		}
	}
}

// A sent file is moved aside without replacing an earlier one of the same
// name; a third identical copy is removed.
func TestMoveSentKeepsEarlierFiles(t *testing.T) {
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	digest := strings.Repeat("ab", 32)
	for i, want := range []string{"a.csv", "a.csv." + digest[:12], ""} {
		if err := os.WriteFile(filepath.Join(dir, "a.csv"), []byte{byte(i)}, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := moveSent(root, "a.csv", digest); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Lstat(filepath.Join(dir, "a.csv")); !os.IsNotExist(err) {
			t.Fatal("left in the folder", i)
		}
		if want != "" {
			if b, err := os.ReadFile(filepath.Join(dir, agentSentFolder, want)); err != nil || b[0] != byte(i) {
				t.Fatal("not moved to", want, err)
			}
		}
	}
	if entries, _ := os.ReadDir(filepath.Join(dir, agentSentFolder)); len(entries) != 2 {
		t.Fatal("sent folder", entries)
	}
}

func TestAgentRestartStatusAndReleaseRecord(t *testing.T) {
	if exitStatus(errAgentRestart) != 75 || exitStatus(fmt.Errorf("wrapped: %w", errAgentRestart)) != 75 || exitStatus(errAgentRefused) != 78 || exitStatus(fmt.Errorf("check-in: %w", errAgentRefused)) != 78 || exitStatus(errors.New("other")) != 1 {
		t.Fatal("exit status")
	}
	dir := t.TempDir()
	if r, err := readInstalled(dir); err != nil || r.Release != 0 {
		t.Fatal("no record", r, err)
	}
	if err := replaceFile(dir, agentReleaseName, []byte(`{"release":3,"version":"v3","file":"freightctl","sha256":"ab"}`)); err != nil {
		t.Fatal(err)
	}
	if r, err := readInstalled(dir); err != nil || r.Release != 3 {
		t.Fatal("record", r, err)
	}
	for _, bad := range []string{`{"release":0}`, `{"release":2,"extra":1}`, `not json`} {
		if err := replaceFile(dir, agentReleaseName, []byte(bad)); err != nil {
			t.Fatal(err)
		}
		if _, err := readInstalled(dir); err == nil {
			t.Fatal("accepted", bad)
		}
	}
}

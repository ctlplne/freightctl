package main

import (
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// TestOperationsDocNamesRealCommandsAndPages keeps docs/operations.md
// honest: every `freightctl <command>` it names is a command this binary
// lists, every serve flag it names is a real flag, and every page it links
// exists.
func TestOperationsDocNamesRealCommandsAndPages(t *testing.T) {
	raw, err := os.ReadFile("../../docs/operations.md")
	if err != nil {
		t.Fatal(err)
	}
	doc := string(raw)
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	previous := os.Stdout
	os.Stdout = w
	// Somebody has to read meanwhile: on Windows a pipe holds less than the
	// usage text, and printing it would wait for ever.
	read := make(chan []byte, 1)
	go func() { text, _ := io.ReadAll(r); read <- text }()
	_ = run(nil)
	os.Stdout = previous
	w.Close()
	usage := <-read
	known := map[string]bool{}
	for _, name := range regexp.MustCompile(`[a-z][a-z0-9-]+`).FindAllString(string(usage), -1) {
		known[name] = true
	}
	named := regexp.MustCompile("`freightctl ([a-z][a-z0-9-]*)").FindAllStringSubmatch(doc, -1)
	if len(named) < 10 {
		t.Fatalf("expected the runbooks to name commands, found %d", len(named))
	}
	for _, m := range named {
		if !known[m[1]] {
			t.Errorf("docs/operations.md names freightctl %s, which this binary does not list", m[1])
		}
	}
	sources, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	var defined strings.Builder
	for _, name := range sources {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		source, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		defined.Write(source)
	}
	for _, flag := range regexp.MustCompile("`-([a-z][a-z-]+)`").FindAllStringSubmatch(doc, -1) {
		if !strings.Contains(defined.String(), `"`+flag[1]+`"`) {
			t.Errorf("docs/operations.md names flag -%s, which no command defines", flag[1])
		}
	}
	for _, link := range regexp.MustCompile(`\]\(([a-z0-9-]+\.md)(?:#[a-z0-9-]+)?\)`).FindAllStringSubmatch(doc, -1) {
		if _, err := os.Stat(filepath.Join("../../docs", link[1])); err != nil {
			t.Errorf("docs/operations.md links %s, which does not exist", link[1])
		}
	}
}

package api

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"testing"
)

// A refusal answers {"error": "<code>"} with a stable code a client can act
// on (GOAL §16). Think of the codes on a vending machine's display: each
// one only helps if the manual says what it means. A route's own codes are
// named in its contract; codes from shared layers are listed once in
// docs/api.md, "Refusals any route can give".

var sharedRefusals struct {
	once  sync.Once
	codes map[string]bool
	err   error
}

// sharedRefusalCodes reads the codes of the shared refusal table in
// docs/api.md: the backticked first cell of each row.
func sharedRefusalCodes() (map[string]bool, error) {
	sharedRefusals.once.Do(func() {
		raw, err := os.ReadFile(filepath.Join("..", "..", "docs", "api.md"))
		if err != nil {
			sharedRefusals.err = err
			return
		}
		_, section, found := strings.Cut(string(raw), "### Refusals any route can give\n")
		if !found {
			sharedRefusals.err = os.ErrNotExist
			return
		}
		if end := strings.Index(section, "\n#"); end >= 0 {
			section = section[:end]
		}
		sharedRefusals.codes = map[string]bool{}
		for _, m := range regexp.MustCompile("(?m)^\\| `([a-z0-9_]+)` \\|").FindAllStringSubmatch(section, -1) {
			sharedRefusals.codes[m[1]] = true
		}
	})
	return sharedRefusals.codes, sharedRefusals.err
}

// contractWords is every lower-case word of a contract's text, so a code
// is named when it appears whole (never as part of a longer code).
func contractWords(text string) map[string]bool {
	words := map[string]bool{}
	for _, word := range regexp.MustCompile(`[a-z0-9_]+`).FindAllString(text, -1) {
		words[word] = true
	}
	return words
}

var (
	refusalLiteral = regexp.MustCompile(`fail\(w,\s*[^,]+,\s*"([a-z0-9_]+)"(?:\+([a-z]+)\+"([a-z0-9_]+)")?\)`)
	refusalMapping = regexp.MustCompile(`return\s+(?:[0-9]{3}|http\.Status[A-Za-z]+),\s*"([a-z0-9_]+)"`)
)

// TestEveryRefusalCodeIsDocumented: every refusal code the HTTPS server can
// send, as a literal or from an error mapping, is named in some published
// contract or in the shared table. A code built from a WebDAV operation
// name is checked for each operation that builds it (move and copy).
func TestEveryRefusalCodeIsDocumented(t *testing.T) {
	shared, err := sharedRefusalCodes()
	if err != nil || len(shared) < 10 {
		t.Fatal("the shared refusal table in docs/api.md is unreadable", err, len(shared))
	}
	contracts, err := filepath.Glob(filepath.Join("..", "..", "docs", "api", "*.openapi.json"))
	if err != nil || len(contracts) == 0 {
		t.Fatal("no contracts", err)
	}
	named := map[string]bool{}
	for _, file := range contracts {
		raw, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for word := range contractWords(string(raw)) {
			named[word] = true
		}
	}
	documented := func(code string) bool { return shared[code] || named[code] }
	sources, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	codes := map[string]string{}
	for _, file := range sources {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		raw, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range refusalLiteral.FindAllStringSubmatch(string(raw), -1) {
			switch {
			case m[2] == "":
				codes[m[1]] = file
			case m[2] == "operation":
				for _, operation := range []string{"move", "copy"} {
					codes[m[1]+operation+m[3]] = file
				}
			default:
				t.Fatalf("%s builds a refusal code from %q; teach this test which values it takes", file, m[2])
			}
		}
		for _, m := range refusalMapping.FindAllStringSubmatch(string(raw), -1) {
			codes[m[1]] = file
		}
	}
	var missing []string
	for code, file := range codes {
		if !documented(code) {
			missing = append(missing, code+" ("+file+")")
		}
	}
	sort.Strings(missing)
	if len(missing) != 0 {
		t.Fatalf("%d of %d refusal codes are named in no contract and not in the shared table: %v", len(missing), len(codes), missing)
	}
	t.Logf("all %d refusal codes the server can send are documented", len(codes))
}

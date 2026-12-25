package architecture

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	secure "github.com/ctlplne/freightctl/internal/crypto"
)

// The two licenses in LICENSE are other people's texts, and the Business
// Source License forbids changing it: only its parameters are ours to write.
// The digests are of the official texts, SPDX's BUSL-1.1 and Mozilla's
// MPL-2.0, as words with one space between them and straight quotes, so that
// wrapping a line changes nothing and a changed word does.
func TestTheLicenseKeepsTheOfficialTexts(t *testing.T) {
	root := filepath.Join("..", "..")
	raw, err := os.ReadFile(filepath.Join(root, "LICENSE"))
	if err != nil {
		t.Fatal(err)
	}
	text := strings.NewReplacer("“", `"`, "”", `"`, "‘", "'", "’", "'").Replace(string(raw))
	for _, official := range []struct{ name, from, to, digest string }{
		{"Business Source License 1.1", "Business Source License 1.1\n\nLicense text copyright", "4. Not to modify this License in any other way.", "f8cc5d89d8995b6eb822182fc5c525d99dde1c422b496e17b946830331e565b5"},
		{"Mozilla Public License 2.0", "Mozilla Public License Version 2.0\n==", "defined by the Mozilla Public License, v. 2.0.", "e8ba82e63ba908724aaee6043943c5a2629b9ebf1af581ea0eea19a713123685"},
	} {
		start, end := strings.Index(text, official.from), strings.LastIndex(text, official.to)
		if start < 0 || end < start {
			t.Fatal("LICENSE lacks the ", official.name)
		}
		if got := secure.Digest([]byte(strings.Join(strings.Fields(text[start:end+len(official.to)]), " "))); got != official.digest {
			t.Errorf("the words of the %s were changed: %s", official.name, got)
		}
	}
	words := strings.Join(strings.Fields(text), " ")
	for _, parameter := range []string{
		"Licensor: certctl LLC Licensed Work: freightctl — every file in this repository outside the top-level `third_party/` directory.",
		"Change Date: Four years from the date the Licensed Work is published. Change License: Mozilla Public License 2.0",
		// Partners on somebody's own deployment are the point of the product.
		"exchange files and other artifacts with your own customers, suppliers, and other partners, and let them use your deployment for that",
	} {
		if !strings.Contains(words, parameter) {
			t.Errorf("LICENSE no longer says: %s", parameter)
		}
	}

	// A directory with a license of its own must be named there, and code we
	// did not write must keep the license it came with.
	entries, err := os.ReadDir(root)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if entry.IsDir() && slices.Contains([]string{"ee", "clients"}, entry.Name()) && !strings.Contains(text, "`"+entry.Name()+"/`") {
			t.Errorf("%s/ has terms of its own (GOAL.md section 2), and LICENSE does not name it", entry.Name())
		}
	}
	upstream, err := os.ReadDir(filepath.Join(root, "third_party"))
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range upstream {
		if !entry.IsDir() {
			continue
		}
		files, err := os.ReadDir(filepath.Join(root, "third_party", entry.Name()))
		if err != nil || !slices.ContainsFunc(files, func(f os.DirEntry) bool { return strings.HasPrefix(strings.ToLower(f.Name()), "license") }) {
			t.Errorf("third_party/%s has no license beside it (%v)", entry.Name(), err)
		}
	}
}

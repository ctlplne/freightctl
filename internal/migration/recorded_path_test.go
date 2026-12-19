package migration

import (
	"encoding/json"
	"testing"
)

// A recorded difference names a file exactly as the JSON report does, even
// when the old server's name is not UTF-8: each invalid byte reads U+FFFD.
func TestRecordedPathMatchesTheReport(t *testing.T) {
	for _, name := range []string{"plain/a.csv", "café/ü.txt", "bad\xff\xfe.bin", "mixed\xe2\x82.txt", "new\nline", "\xc0"} {
		raw, err := json.Marshal(name)
		if err != nil {
			t.Fatal(err)
		}
		var reported string
		if err = json.Unmarshal(raw, &reported); err != nil {
			t.Fatal(err)
		}
		if got := recordedPath(name); got != reported {
			t.Fatalf("%q recorded as %q, reported as %q", name, got, reported)
		}
	}
	if recordedPath("a\x00b") != "a�b" {
		t.Fatal("NUL is not stored")
	}
}

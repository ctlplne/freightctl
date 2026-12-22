package custody

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"testing"
)

// A receiver writes a file through one handle and marks it "in use" through
// another. Everybody else must see the mark, the receiver's own bytes must
// pass it, and it must end with its handle.
func TestTheInUseMarkIsSeenAndStopsNoBytes(t *testing.T) {
	name := filepath.Join(t.TempDir(), "object")
	open := func(flags int) *os.File {
		t.Helper()
		f, err := os.OpenFile(name, flags, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = f.Close() })
		return f
	}
	held := func(when string, want bool) {
		t.Helper()
		f := open(os.O_RDONLY)
		defer f.Close()
		if got, err := fileHeld(f); err != nil || got != want {
			t.Fatalf("%s: held %v, %v; want %v", when, got, err, want)
		}
	}
	data := open(os.O_RDWR | os.O_CREATE | os.O_EXCL)
	hold := open(os.O_RDWR)
	held("before the mark", false)
	if err := holdFile(hold); err != nil {
		t.Fatal(err)
	}
	held("marked", true)
	held("asking does not end the mark", true)

	body := bytes.Repeat([]byte("settlement\n"), 4096)
	if err := data.Truncate(int64(len(body)) + 1<<20); err != nil {
		t.Fatal(err)
	}
	if _, err := data.Write(body); err != nil {
		t.Fatal("the mark stopped the receiver's own bytes", err)
	}
	if err := data.Truncate(int64(len(body))); err != nil {
		t.Fatal(err)
	}
	if err := data.Sync(); err != nil {
		t.Fatal(err)
	}
	reader := open(os.O_RDONLY)
	if got, err := io.ReadAll(reader); err != nil || !bytes.Equal(got, body) {
		t.Fatal("the bytes read beside the mark differ", len(got), err)
	}
	if err := reader.Close(); err != nil {
		t.Fatal(err)
	}
	if err := data.Close(); err != nil {
		t.Fatal(err)
	}
	held("closing the other handles does not end the mark", true)
	if err := hold.Close(); err != nil {
		t.Fatal(err)
	}
	held("closing its own handle does", false)
}

//go:build darwin || linux || freebsd || netbsd || openbsd

package custody

import (
	"path/filepath"
	"testing"
)

// The custody filesystem reports a positive size and a free figure no larger
// than it; a storage opened without a path cannot say and does not guess.
func TestFilesystemSpaceIsReportedAndBounded(t *testing.T) {
	d, err := Open(filepath.Join(t.TempDir(), "custody"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	free, size, err := d.FilesystemSpace()
	if err != nil || size <= 0 || free < 0 || free > size {
		t.Fatalf("free %d of %d: %v", free, size, err)
	}
	if _, _, err = (&Disk{}).FilesystemSpace(); err != ErrSpaceUnknown {
		t.Fatal("a pathless disk guessed its space:", err)
	}
}

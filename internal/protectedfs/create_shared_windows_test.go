//go:build windows

package protectedfs

import (
	"os"
	"path/filepath"
	"testing"
)

// TestOnlySharedFilesTakeASecondWriter: an ordinary new file is its
// creator's alone until it is closed. One that was made to be shared can be
// opened, written, renamed and removed meanwhile, and is no less private.
func TestOnlySharedFilesTakeASecondWriter(t *testing.T) {
	path := filepath.Join(t.TempDir(), "private")
	if err := EnsureDirectory(path); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(path)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	alone, err := CreateAt(root, "alone")
	if err != nil {
		t.Fatal(err)
	}
	defer alone.Close()
	if second, err := root.OpenFile("alone", os.O_RDWR, 0); err == nil {
		second.Close()
		t.Error("a second writer opened a file that is its creator's alone")
	}
	shared, err := CreateSharedAt(root, "shared")
	if err != nil {
		t.Fatal(err)
	}
	defer shared.Close()
	second, err := root.OpenFile("shared", os.O_RDWR, 0)
	if err != nil {
		t.Fatal("a second handle", err)
	}
	defer second.Close()
	if err = ValidateFile(second); err != nil {
		t.Error("a shared file is less private", err)
	}
	if _, err = second.WriteAt([]byte("from the second"), 0); err != nil {
		t.Error(err)
	}
	if err = root.Rename("shared", "renamed"); err != nil {
		t.Error("rename it meanwhile", err)
	}
	if err = root.Remove("renamed"); err != nil {
		t.Error("remove it meanwhile", err)
	}
}

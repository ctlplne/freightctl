package custody

import (
	"os"
	"path/filepath"
	"testing"
)

func TestUsageCountsCustodyObjectsAndRefusesForeignEntries(t *testing.T) {
	root := filepath.Join(t.TempDir(), "custody")
	d, err := Open(root)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if bytes, objects, err := d.Usage(); err != nil || bytes != 0 || objects != 0 {
		t.Fatalf("empty root: %d %d %v", bytes, objects, err)
	}
	for name, size := range map[string]int{"a": 3, "b": 1000, "c": 0} {
		if err = os.WriteFile(filepath.Join(root, name), make([]byte, size), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if bytes, objects, err := d.Usage(); err != nil || bytes != 1003 || objects != 3 {
		t.Fatalf("usage: %d %d %v", bytes, objects, err)
	}
	if err = os.Mkdir(filepath.Join(root, "foreign"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, _, err = d.Usage(); err == nil {
		t.Fatal("non-file entry counted")
	}
}

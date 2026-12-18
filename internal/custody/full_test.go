//go:build !windows

package custody

import (
	"errors"
	"io/fs"
	"path/filepath"
	"syscall"
	"testing"
)

// A full filesystem or an exhausted quota is named ErrStorageFull, keeps its
// cause in the text, and never reopens or swaps the storage handle (it is not
// a stale handle). Other errors pass through unchanged.
func TestFullStorageIsNamedAndNeverReopensTheHandle(t *testing.T) {
	d, err := Open(filepath.Join(t.TempDir(), "custody"))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	held := d.root()
	for name, cause := range map[string]syscall.Errno{"full filesystem": syscall.ENOSPC, "disk quota": syscall.EDQUOT} {
		err = &fs.PathError{Op: "write", Path: "object", Err: cause}
		d.heal(&err)
		if !errors.Is(err, ErrStorageFull) || !errors.Is(storageFull(err), ErrStorageFull) || errors.Is(err, ErrStorageStale) || d.root() != held {
			t.Fatalf("%s: %v (handle swapped %v)", name, err, d.root() != held)
		}
		if again := storageFull(err); again != err {
			t.Fatalf("%s: wrapped twice: %v", name, again)
		}
	}
	other := errors.New("permission denied")
	if storageFull(other) != other {
		t.Fatal("another error was renamed")
	}
	if storageFull(nil) != nil {
		t.Fatal("no error became an error")
	}
}

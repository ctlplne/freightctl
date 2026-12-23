package custody

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	secure "github.com/ctlplne/freightctl/internal/crypto"
)

// TestStorageThatIsTakenAwayIsNoticed: whatever happens to the storage while
// a server holds it, the server either says so or still writes to the place
// its next start will find. A directory that was moved goes on working
// through the old handle, so it is the one that has to be looked for.
func TestStorageThatIsTakenAwayIsNoticed(t *testing.T) {
	aside := func(p string) error { return os.Rename(p, p+"-aside") }
	identity := func(p string) string { return filepath.Join(p, StorageIdentityName) }
	for name, lose := range map[string]func(string) error{
		"moved away": aside,
		"replaced by an empty directory": func(p string) error {
			return errors.Join(aside(p), os.Mkdir(p, 0o700))
		},
		"replaced by other storage": func(p string) error {
			if err := aside(p); err != nil {
				return err
			}
			other, err := Open(p)
			if err != nil {
				return err
			}
			return other.Close()
		},
		"deleted":          os.RemoveAll,
		"without identity": func(p string) error { return os.Remove(identity(p)) },
	} {
		t.Run(name, func(t *testing.T) {
			if runtime.GOOS == "windows" {
				t.Skip("Windows keeps a directory in place while a process holds it")
			}
			path := filepath.Join(t.TempDir(), "custody")
			d, err := Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer d.Close()
			if err = lose(path); err != nil {
				t.Fatal(err)
			}
			for range 2 {
				if _, _, err = d.Usage(); err == nil {
					t.Error("counted as healthy")
				}
				if in, err := d.reserve(object(), 10, 1<<20); err == nil {
					in.discard()
					t.Error("took a file")
				}
				small := strings.NewReader("small")
				if err := d.Stage(object(), small, 5, secure.Digest([]byte("small")), 1<<20); err == nil {
					t.Error("took a small file")
				}
			}
			if name != "moved away" {
				return
			}
			// Back where it was, it is the same storage and simply works.
			if err = os.Rename(path+"-aside", path); err != nil {
				t.Fatal(err)
			}
			if _, _, err = d.Usage(); err != nil {
				t.Error("after it came back", err)
			}
		})
	}
}

// TestACopyOfTheStorageTakesItsPlace: a restore puts a copy with the same
// identity at the path. The next try works, and in the copy.
func TestACopyOfTheStorageTakesItsPlace(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows keeps a directory in place while a process holds it")
	}
	path := filepath.Join(t.TempDir(), "custody")
	d, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if err = os.Rename(path, path+"-old"); err != nil {
		t.Fatal(err)
	}
	if err = os.CopyFS(path, os.DirFS(path+"-old")); err != nil {
		t.Fatal(err)
	}
	for name, mode := range map[string]os.FileMode{".": 0o700, UsageName: 0o600, StorageIdentityName: 0o400} {
		if err = os.Chmod(filepath.Join(path, name), mode); err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
	}
	if err = d.CheckIdentity(); !errors.Is(err, ErrStorageStale) {
		t.Fatal("the first try", err)
	}
	in, err := d.reserve(object(), 5, 1<<20)
	if err != nil {
		t.Fatal("the second try", err)
	}
	defer in.discard()
	if _, err = os.Lstat(filepath.Join(path, incomingPrefix+in.name)); err != nil {
		t.Fatal("the file went to the old directory", err)
	}
}

//go:build !windows

package custody

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	secure "github.com/ctlplne/freightctl/internal/crypto"
)

// A stale handle (what NFS reports after the server lost or replaced the
// directory's handle) makes the operation fail once; heal reopens the
// storage by path only when it still holds the same storage identity.
func TestStaleStorageHandleReopensOnlyTheSameStorage(t *testing.T) {
	stale := func() error { return &fs.PathError{Op: "open", Path: ".", Err: syscall.ESTALE} }
	base := t.TempDir()
	path := filepath.Join(base, "custody")
	d, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	first := d.root()

	// Same storage behind the path: reopened, retry advised.
	err = stale()
	d.heal(&err)
	if !errors.Is(err, ErrStorageStale) || errors.Is(err, ErrStorageIdentity) || d.root() == first {
		t.Fatalf("same storage: %v, reopened %v", err, d.root() != first)
	}
	if err = d.CheckIdentity(); err != nil {
		t.Fatal("reopened storage:", err)
	}

	// Other errors are left alone.
	other := errors.New("disk full")
	err = other
	d.heal(&err)
	if err != other {
		t.Fatal("a non-stale error was rewritten:", err)
	}

	// Other storage now sits at the path (restored from the wrong backup):
	// refused, and the handle is not swapped onto it.
	current := d.root()
	if err = os.Rename(path, filepath.Join(base, "moved")); err != nil {
		t.Fatal(err)
	}
	replacement, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	replacement.Close()
	err = stale()
	d.heal(&err)
	if !errors.Is(err, ErrStorageIdentity) || errors.Is(err, ErrStorageStale) || d.root() != current {
		t.Fatalf("other storage: %v", err)
	}

	// Nothing at the path: still stale, nothing swapped.
	if err = os.RemoveAll(path); err != nil {
		t.Fatal(err)
	}
	err = stale()
	d.heal(&err)
	if !errors.Is(err, ErrStorageStale) || d.root() != current {
		t.Fatalf("missing storage: %v", err)
	}
}

// A storage directory deleted and replaced by a copy is not always reported
// as stale: a server (or a local filesystem) can keep the old directory alive
// while the process holds it, so a lookup through the old handle finds
// nothing. heal sees that the handle no longer names the directory at the
// storage path, reopens it with the same identity check and asks for a
// retry; an object that is simply missing is still reported as missing.
func TestReplacedStorageDirectoryIsReopened(t *testing.T) {
	base := t.TempDir()
	path := filepath.Join(base, "custody")
	d, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	data := []byte("exact bytes")
	sum := secure.Digest(data)
	name := Name("00000000-0000-4000-8000-000000000001", "00000000-0000-4000-8000-000000000002", "00000000-0000-4000-8000-000000000003")
	if err = d.Stage(name, bytes.NewReader(data), int64(len(data)), sum, 1<<40); err != nil {
		t.Fatal(err)
	}
	missing := Name("00000000-0000-4000-8000-000000000001", "00000000-0000-4000-8000-000000000002", "00000000-0000-4000-8000-000000000004")
	if _, err = d.Verified(missing, 1, sum); !errors.Is(err, fs.ErrNotExist) || errors.Is(err, ErrStorageStale) {
		t.Fatal("a missing object in the right storage:", err)
	}

	// Copy the storage, delete the original under the open handle, move the
	// copy into place (a restore).
	copyTree(t, path, filepath.Join(base, "copy"))
	first := d.root()
	if err = os.RemoveAll(path); err != nil {
		t.Fatal(err)
	}
	if err = os.Rename(filepath.Join(base, "copy"), path); err != nil {
		t.Fatal(err)
	}
	if _, err = d.Verified(name, int64(len(data)), sum); !errors.Is(err, ErrStorageStale) || d.root() == first {
		t.Fatalf("replaced directory: %v, reopened %v", err, d.root() != first)
	}
	f, err := d.Verified(name, int64(len(data)), sum)
	if err != nil {
		t.Fatal("retry after reopening:", err)
	}
	f.Close()

	// Replaced by an empty directory: refused, handle kept.
	current := d.root()
	if err = os.RemoveAll(path); err != nil {
		t.Fatal(err)
	}
	if err = os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err = d.Verified(name, int64(len(data)), sum); !errors.Is(err, ErrStorageIdentity) || d.root() != current {
		t.Fatal("empty replacement:", err)
	}
	if entries, _ := os.ReadDir(path); len(entries) != 0 {
		t.Fatal("wrote into the empty replacement", entries)
	}
}

func copyTree(t *testing.T, from, to string) {
	t.Helper()
	err := filepath.WalkDir(from, func(p string, e fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(from, p)
		target := filepath.Join(to, rel)
		info, err := e.Info()
		if err != nil {
			return err
		}
		if e.IsDir() {
			return os.Mkdir(target, info.Mode().Perm())
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(target, b, info.Mode().Perm())
	})
	if err != nil {
		t.Fatal(err)
	}
}

// A restore can replace the storage directory while an upload is arriving.
// The copy then holds the upload's reserved file at its full size but only
// partly filled, while the rest of the bytes go to the old directory. That
// copy must never be named and sealed as the file: the sender is asked to
// try again, and the copy's leftover goes too.
func TestStorageReplacedWhileBytesArrivePublishesNothing(t *testing.T) {
	for _, copied := range []bool{true, false} {
		base := t.TempDir()
		path := filepath.Join(base, "custody")
		d, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		defer d.Close()
		data := bytes.Repeat([]byte("every byte counts\n"), 1<<16)
		size, sum := int64(len(data)), secure.Digest(data)
		name := Name("00000000-0000-4000-8000-000000000001", "00000000-0000-4000-8000-000000000002", "00000000-0000-4000-8000-000000000003")
		in, err := d.reserve(name, size, 1<<30)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = in.Write(data[:len(data)/2]); err != nil {
			t.Fatal(err)
		}
		if err = in.data.Sync(); err != nil {
			t.Fatal(err)
		}
		other := filepath.Join(base, "copy")
		copyTree(t, path, other)
		if !copied { // the backup was made before the upload began
			if err = os.Remove(filepath.Join(other, incomingPrefix+name)); err != nil {
				t.Fatal(err)
			}
		}
		if err = os.RemoveAll(path); err != nil {
			t.Fatal(err)
		}
		if err = os.Rename(other, path); err != nil {
			t.Fatal(err)
		}
		// Another request notices first and reopens the storage.
		missing := Name("00000000-0000-4000-8000-000000000001", "00000000-0000-4000-8000-000000000002", "00000000-0000-4000-8000-000000000004")
		if _, err = d.Verified(missing, 1, sum); !errors.Is(err, ErrStorageStale) {
			t.Fatal("the replacement went unnoticed:", err)
		}
		if _, err = in.Write(data[len(data)/2:]); err != nil {
			t.Fatal(err)
		}
		if err = in.settle(size); err != nil {
			t.Fatal(err)
		}
		if got := in.sum(); got != sum {
			t.Fatal("the receiver itself saw other bytes", got)
		}
		if err = in.publish(size, sum); !errors.Is(err, ErrStorageStale) {
			t.Fatalf("copied %v: the half-filled copy was published: %v", copied, err)
		}
		in.discard()
		entries, err := os.ReadDir(path)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range entries {
			if strings.HasSuffix(e.Name(), name) {
				t.Fatalf("copied %v: left behind %s", copied, e.Name())
			}
		}
	}
}

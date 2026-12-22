package custody

import (
	"io"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

// A server that enforces locks refuses other handles the locked bytes, so
// the mark may cover none that an object can have.
func TestTheInUseMarkCoversNoneOfTheObject(t *testing.T) {
	name := filepath.Join(t.TempDir(), "object")
	hold, err := os.OpenFile(name, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer hold.Close()
	if err = holdFile(hold); err != nil {
		t.Fatal(err)
	}
	other, err := os.OpenFile(name, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	content := &unix.Flock_t{Type: unix.F_WRLCK, Whence: io.SeekStart, Start: 0, Len: 1 << 40}
	if err = unix.FcntlFlock(other.Fd(), unix.F_OFD_GETLK, content); err != nil || content.Type != unix.F_UNLCK {
		t.Fatal("the mark covers bytes of the object", content.Type, err)
	}
	if err = unix.Flock(int(other.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		t.Fatal("the mark is a lock on the whole file", err)
	}
}

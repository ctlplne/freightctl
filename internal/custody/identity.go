package custody

import (
	"errors"
	"io"
	"os"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/protectedfs"
	"github.com/ctlplne/freightctl/internal/store"
)

const StorageIdentityName = ".freightctl-storage-id"
const pendingIdentityPrefix = ".freightctl-storage-pending-"

var ErrStorageIdentity = errors.New("storage identity is missing or differs from the upload's recorded store")

func readIdentity(root *os.Root) (string, error) {
	st, err := root.Lstat(StorageIdentityName)
	if err != nil {
		return "", errors.Join(ErrStorageIdentity, err)
	}
	if !st.Mode().IsRegular() || st.Size() != 36 {
		return "", ErrStorageIdentity
	}
	f, err := root.Open(StorageIdentityName)
	if err != nil {
		return "", errors.Join(ErrStorageIdentity, err)
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(st, opened) || opened.Size() != 36 {
		return "", ErrStorageIdentity
	}
	state, err := protectedfs.Protection(f)
	if err != nil || state != protectedfs.PrivateSealed {
		return "", ErrStorageIdentity
	}
	data, err := io.ReadAll(io.LimitReader(f, 37))
	if err != nil || !store.ValidID(string(data)) {
		return "", ErrStorageIdentity
	}
	return string(data), nil
}
func initializeIdentity(root *os.Root) (string, error) {
	if _, err := root.Lstat(StorageIdentityName); err == nil {
		return readIdentity(root)
	} else if !os.IsNotExist(err) {
		return "", ErrStorageIdentity
	}
	name := pendingIdentityPrefix + secure.NewID()
	id := secure.NewID()
	f, err := protectedfs.CreateAt(root, name)
	if err != nil {
		return "", err
	}
	defer f.Close()
	defer root.Remove(name)
	if _, err = f.Write([]byte(id)); err != nil {
		return "", err
	}
	if err = protectedfs.SealReadOnly(f); err != nil {
		return "", err
	}
	if err = f.Sync(); err != nil {
		return "", err
	}
	if err = f.Close(); err != nil {
		return "", err
	}
	// A complete synced identity becomes visible atomically; a racing initializer
	// reads the winner instead of observing a half-written marker.
	if err = root.Link(name, StorageIdentityName); err != nil && !os.IsExist(err) {
		return "", err
	}
	if err = syncRoot(root); err != nil {
		return "", err
	}
	if err = root.Remove(name); err != nil {
		return "", err
	}
	if err = syncRoot(root); err != nil {
		return "", err
	}
	return readIdentity(root)
}
func (d *Disk) Identity() string { return d.identity }

// Path is where the operator put this storage.
func (d *Disk) Path() string { return d.path }
func (d *Disk) CheckIdentity() (err error) {
	defer d.heal(&err)
	if err = d.inPlace(); err != nil {
		return err
	}
	current, err := readIdentity(d.root())
	if err != nil {
		return err
	}
	if current != d.identity {
		return ErrStorageIdentity
	}
	return nil
}
func (s *Service) checkUploadStorage(u *store.UploadSession) error {
	if s.Disk == nil || u.StorageID == "" || u.StorageID != s.Disk.Identity() {
		return ErrStorageIdentity
	}
	return s.Disk.CheckIdentity()
}

// errStorageMoved says the storage path no longer leads to the directory this
// process holds. Its handle goes on working wherever the directory went, so
// without this a server would accept files into a place that its next start
// does not find. heal then opens what the path leads to now, if that is the
// same storage.
var errStorageMoved = errors.New("the custody storage path leads to another directory than the one in use")

func (d *Disk) inPlace() error {
	if d.path == "" {
		return nil
	}
	named, err := os.Stat(d.path)
	if err != nil {
		return err
	}
	held, err := d.root().Stat(".")
	if err != nil {
		return err
	}
	if !os.SameFile(named, held) {
		return errStorageMoved
	}
	return nil
}

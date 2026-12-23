package protectedfs

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
)

// CreateDirectoryExclusive never adopts or changes an existing directory. The
// Windows owner-only descriptor is attached as part of directory creation.
func CreateDirectoryExclusive(path string) (*os.File, error) {
	f, err := platformDirectory(path)
	if err != nil {
		return nil, err
	}
	if err = ValidateDirectory(f); err != nil {
		return nil, errors.Join(err, f.Close())
	}
	return f, nil
}

// EnsureDirectory creates missing private directories without changing an
// existing object's permissions. Only the final configured directory must be
// private;an existing shared ancestor is never adopted as private storage.
func EnsureDirectory(path string) error {
	path = filepath.Clean(path)
	f, err := os.Open(path)
	if err == nil {
		return errors.Join(ValidateDirectory(f), f.Close())
	}
	if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	parent := filepath.Dir(path)
	if parent == path {
		return ErrPrivacy
	}
	info, err := os.Stat(parent)
	if errors.Is(err, os.ErrNotExist) {
		if err = EnsureDirectory(parent); err != nil {
			return err
		}
	} else if err != nil {
		return err
	} else if !info.IsDir() {
		return ErrPrivacy
	}
	f, err = CreateDirectoryExclusive(path)
	if errors.Is(err, os.ErrExist) {
		// A concurrent initializer may have created it;validate the winner.
		f, err = os.Open(path)
		if err == nil {
			return errors.Join(ValidateDirectory(f), f.Close())
		}
	}
	if err != nil {
		return err
	}
	return f.Close()
}

func privateLeaf(name string) bool {
	if name == "" || len(name) > 255 || name == "." || name == ".." || strings.HasSuffix(name, ".") {
		return false
	}
	for _, b := range []byte(name) {
		if !(b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' || b == '.' || b == '-' || b == '_') {
			return false
		}
	}
	return !reservedLeaf(name)
}

func reservedLeaf(name string) bool {
	base := strings.ToUpper(strings.SplitN(name, ".", 2)[0])
	if base == "CON" || base == "PRN" || base == "AUX" || base == "NUL" || len(base) == 4 && (strings.HasPrefix(base, "COM") || strings.HasPrefix(base, "LPT")) && base[3] >= '1' && base[3] <= '9' {
		return true
	}
	return false
}

// CreateAt exclusively creates one private flat object relative to the held
// root. It never reconstructs the root pathname or follows a leaf reparse point.
//
// On Windows nobody else can open it for writing, rename or remove it until
// the returned handle is closed.
func CreateAt(root *os.Root, name string) (*os.File, error) { return createAt(root, name, false) }

// CreateSharedAt does the same for a file that other handles have to open
// while this one is in use: to mark it as in use, or because several
// processes write to it in turn. Its permissions are the same, so only this
// account can do so. Everywhere but on Windows it is CreateAt.
func CreateSharedAt(root *os.Root, name string) (*os.File, error) { return createAt(root, name, true) }

func createAt(root *os.Root, name string, shared bool) (*os.File, error) {
	if root == nil || !privateLeaf(name) {
		return nil, ErrPrivacy
	}
	f, err := platformCreateAt(root, name, shared)
	if err != nil {
		return nil, err
	}
	if err = ValidateFile(f); err != nil {
		return nil, errors.Join(err, f.Close())
	}
	return f, nil
}

// OpenSealableAt opens a private file that CreateAt or CreateSharedAt made
// and somebody closed again, so that SealReadOnly can end its writing. On
// Windows an ordinary handle may write the bytes but not change who may.
func OpenSealableAt(root *os.Root, name string) (*os.File, error) {
	if root == nil || !privateLeaf(name) {
		return nil, ErrPrivacy
	}
	f, err := platformOpenSealableAt(root, name)
	if err != nil {
		return nil, err
	}
	if err = ValidateFile(f); err != nil {
		return nil, errors.Join(err, f.Close())
	}
	return f, nil
}

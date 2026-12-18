package custody

import (
	"errors"
	"fmt"
)

// ErrStorageFull means the filesystem under custody storage has no free
// space left, or the service account's disk quota is used up. Think of a
// warehouse with no empty shelf: the delivery is turned away at the door
// rather than left half unloaded. Nothing past the last confirmed position
// is kept, so an interrupted upload resumes from there once an
// administrator frees space or adds storage. It differs from ErrCapacity,
// freightctl's own configured quota, which an administrator raises in
// freightctl rather than on the filesystem.
var ErrStorageFull = errors.New("custody storage is full: free space or add storage, then retry or resume")

// storageFull names a no-space error from the filesystem as ErrStorageFull,
// keeping the original cause in the text. Any other error is unchanged.
func storageFull(err error) error {
	if err == nil || errors.Is(err, ErrStorageFull) || !noSpace(err) {
		return err
	}
	return fmt.Errorf("%w (%v)", ErrStorageFull, err)
}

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

// ErrFileLimit means that one file is larger than the largest this server
// takes (--max-file-bytes). It is a kind of ErrCapacity, but no freed space
// helps: whoever sent the file must not simply try again.
var ErrFileLimit error = fileLimit{}

type fileLimit struct{}

func (fileLimit) Error() string {
	return "the file is larger than the largest this server takes (--max-file-bytes)"
}
func (fileLimit) Is(target error) bool { return target == ErrCapacity }

// noRoom says that a transfer ended for lack of room, whichever limit it met.
// The part of it that arrived is not kept for a restart then: it would go on
// taking the room that everybody else is short of too.
func noRoom(err error) bool { return errors.Is(err, ErrCapacity) || errors.Is(err, ErrStorageFull) }

// storageFull names a no-space error from the filesystem as ErrStorageFull,
// keeping the original cause in the text. Any other error is unchanged.
func storageFull(err error) error {
	if err == nil || errors.Is(err, ErrStorageFull) || !noSpace(err) {
		return err
	}
	return fmt.Errorf("%w (%v)", ErrStorageFull, err)
}

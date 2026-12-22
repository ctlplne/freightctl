package custody

import (
	"context"
	"errors"
	"io"
	"io/fs"

	"github.com/ctlplne/freightctl/internal/protectedfs"
)

// ReceiveObject stores what generate writes, at most bound bytes, as the
// sealed object name, and answers its exact size and SHA-256. The storage
// lock is held only while room is reserved and while the finished object is
// published, never while generate runs: a slow source holds up nobody else.
// An object that already exists is fs.ErrExist before generate starts; one
// that appeared meanwhile must hold the same bytes.
func (s *Service) ReceiveObject(ctx context.Context, name string, bound int64, generate func(io.Writer) error) (int64, string, error) {
	if s.Disk == nil {
		return 0, "", ErrStorageIdentity
	}
	if bound < 1 || bound > (1<<30)+(16<<20) {
		return 0, "", ErrCapacity
	}
	if err := s.Disk.CheckIdentity(); err != nil {
		return 0, "", err
	}
	unlock, err := s.DB.CustodyLock(ctx)
	if err != nil {
		return 0, "", err
	}
	in, err := s.Disk.reserve(name, bound, s.MaxStored)
	unlock()
	if err != nil {
		return 0, "", err
	}
	defer in.discard()
	out := &generatedWriter{ctx: ctx, writer: in, maximum: bound}
	if err = generate(out); err != nil {
		return 0, "", err
	}
	if err = ctx.Err(); err != nil {
		return 0, "", err
	}
	size, digest := out.count, in.sum()
	if err = in.settle(size); err != nil {
		return 0, "", err
	}
	if unlock, err = s.DB.CustodyLock(ctx); err != nil {
		return 0, "", err
	}
	err = in.publish(size, digest)
	unlock()
	if errors.Is(err, fs.ErrExist) {
		// Another attempt stored the object while this one arrived: the
		// same bytes are the same object, anything else is refused.
		same, err := s.Disk.VerifiedContext(ctx, name, size, digest)
		if err != nil {
			return 0, "", err
		}
		defer same.Close()
		if state, err := protectedfs.Protection(same); err != nil || state != protectedfs.PrivateSealed {
			return 0, "", ErrIntegrity
		}
		return size, digest, nil
	}
	if err != nil {
		return 0, "", err
	}
	in.keep()
	return size, digest, nil
}

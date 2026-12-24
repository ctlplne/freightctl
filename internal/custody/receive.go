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
	return s.receiveObject(ctx, name, bound, bound, generate)
}

// receiveUnannounced is ReceiveObject for a sender who has not said how long
// its file is: at most limit bytes, but only a little room is taken at first
// and more as the file grows, like a guest who asks for another shelf once
// the first is full. Reserving the limit at once would refuse a letter
// because a piano would not fit.
func (s *Service) receiveUnannounced(ctx context.Context, name string, limit int64, generate func(io.Writer) error) (int64, string, error) {
	return s.receiveObject(ctx, name, min(writerRoom, limit), limit, generate)
}

// objectWriter fills an incoming object and takes more room for it, up to
// limit, as it needs it.
type objectWriter struct {
	ctx     context.Context
	service *Service
	in      *incoming
	limit   int64
}

func (w *objectWriter) Write(p []byte) (int, error) {
	if err := w.ctx.Err(); err != nil {
		return 0, err
	}
	if int64(len(p)) > w.limit-w.in.count {
		return 0, ErrFileLimit
	}
	if err := w.service.makeRoom(w.ctx, w.in, w.in.count+int64(len(p)), w.limit); err != nil {
		return 0, err
	}
	return w.in.Write(p)
}

// makeRoom makes sure that the quota holds a place for the object up to end.
func (s *Service) makeRoom(ctx context.Context, in *incoming, end, limit int64) error {
	if end <= in.bound {
		return nil
	}
	unlock, err := s.storageTurn(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	// Double it, so a long file asks only a few times; near a full quota
	// take a little, and in the end only what this write needs.
	for _, want := range []int64{2 * in.bound, end + 1<<20, end} {
		if err = in.grow(min(limit, max(end, want)), s.MaxStored); !errors.Is(err, ErrCapacity) {
			break
		}
	}
	return err
}

// partialRoom asks for room for a partial that is appended to, up to end; the
// quota already knows counted bytes of it. It answers how far the partial may
// go before it has to ask again. The bytes are counted when they are synced,
// so partials written at the same moment can pass the quota by a MiB each.
func (s *Service) partialRoom(name string, end, counted int64) (granted int64, err error) {
	for _, want := range []int64{end + 1<<20, end} {
		if err = s.Disk.Capacity(name, max(want-counted, 0), s.MaxStored); err == nil {
			return want, nil
		} else if !errors.Is(err, ErrCapacity) {
			return 0, err
		}
	}
	return 0, err
}

// receiveObject reserves room bytes to begin with and takes at most bound.
func (s *Service) receiveObject(ctx context.Context, name string, room, bound int64, generate func(io.Writer) error) (int64, string, error) {
	if s.Disk == nil {
		return 0, "", ErrStorageIdentity
	}
	if bound < 1 || bound > (1<<30)+(16<<20) {
		return 0, "", ErrCapacity
	}
	if err := s.Disk.CheckIdentity(); err != nil {
		return 0, "", err
	}
	unlock, err := s.storageTurn(ctx)
	if err != nil {
		return 0, "", err
	}
	in, err := s.Disk.reserve(name, room, s.MaxStored)
	unlock()
	if err != nil {
		return 0, "", err
	}
	defer in.discard()
	if err = generate(&objectWriter{ctx: ctx, service: s, in: in, limit: bound}); err != nil {
		return 0, "", err
	}
	if err = ctx.Err(); err != nil {
		return 0, "", err
	}
	size, digest := in.count, in.sum()
	if err = in.settle(size); err != nil {
		return 0, "", err
	}
	if unlock, err = s.storageTurn(ctx); err != nil {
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

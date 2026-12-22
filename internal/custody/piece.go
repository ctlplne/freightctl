package custody

import (
	"bytes"
	"context"
	"errors"
	"io"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
)

// Piece is one part of a resumable upload that has arrived but does not
// belong to the upload yet. AppendPiece adds it; until then it is only bytes
// in a reserved place, or in memory when they are few.
type Piece struct {
	Size   int64
	SHA256 string
	body   io.Reader // bytes already on this machine
	in     *incoming // or bytes received into a reserved place
}

// ReceivePiece takes the bytes of one piece, at most limit, at their
// sender's pace: no lock and no transaction is held meanwhile, and at most
// smallBody of them is in memory, so any number of slow senders costs little.
// The caller has checked that the account may write to the upload, and must
// call Discard once it is done with the piece. When the sender's line ends
// early, what arrived is returned together with io.ErrUnexpectedEOF.
func (s *Service) ReceivePiece(ctx context.Context, scope store.Scope, limit int64, body io.Reader) (*Piece, error) {
	if limit < 1 || limit > MaxUploadChunk {
		return nil, ErrInput
	}
	if s.Disk == nil {
		return nil, ErrStorageIdentity
	}
	body = contextReader{ctx: ctx, reader: body}
	if limit <= smallBody {
		data, err := io.ReadAll(io.LimitReader(body, limit+1))
		if int64(len(data)) > limit {
			return nil, ErrInput
		}
		if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) {
			return nil, err
		}
		return &Piece{Size: int64(len(data)), SHA256: secure.Digest(data), body: bytes.NewReader(data)}, err
	}
	unlock, err := s.DB.CustodyLock(ctx)
	if err != nil {
		return nil, err
	}
	in, err := s.Disk.reserve(Name(scope.Tenant, scope.Partner, secure.NewID()), limit, s.MaxStored)
	unlock()
	if err != nil {
		return nil, err
	}
	p := &Piece{in: in}
	p.Size, err = in.fill(body)
	if errors.Is(err, ErrCapacity) {
		err = ErrInput // more than the caller allowed
	}
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) {
		p.Discard()
		return nil, err
	}
	p.SHA256 = in.sum()
	if failed := in.settle(p.Size); failed != nil {
		p.Discard()
		return nil, failed
	}
	return p, err
}

// Discard drops a piece that was not added to its upload.
func (p *Piece) Discard() {
	if p != nil {
		p.in.discard()
	}
}

// keep leaves the piece's bytes in place, just before the commit that adds
// it: that commit may have happened even if its answer is lost.
func (p *Piece) keep() {
	if p.in != nil {
		p.in.keep()
	}
}

// store makes the piece a sealed object, under the custody lock, and answers
// the object's identity.
func (p *Piece) store(ctx context.Context, s *Service, scope store.Scope) (string, error) {
	if p.in != nil {
		return p.in.object(), p.in.publish(p.Size, p.SHA256)
	}
	id := secure.NewID()
	if err := s.Disk.Capacity(p.Size, s.MaxStored); err != nil {
		return "", err
	}
	return id, s.Disk.Stage(Name(scope.Tenant, scope.Partner, id), contextReader{ctx: ctx, reader: p.body}, p.Size, p.SHA256)
}

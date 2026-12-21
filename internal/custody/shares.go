package custody

import (
	"context"
	"errors"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
)

// Share-link retrieval has two steps, so a browser can save the file as an
// ordinary native download under a strict page policy:
//
//  1. Admit: the link secret and passcode are checked and one download is
//     used. The answer is a retrieval ID, a 60-second single-use ticket.
//  2. Stream: the link secret and ticket open the verified immutable
//     revision. Each bounded read rechecks the creator's credential, file
//     access and the link itself.

func (s *Service) shareTransaction(ctx context.Context, tenant, partner, id, secret string) (store.Scope, *store.Transaction, error) {
	digest, ok := secure.ShareSecretDigest(secret)
	if !ok {
		return store.Scope{}, nil, store.ErrShareNotFound
	}
	scope, err := s.DB.ShareScope(ctx, tenant, partner, id, digest)
	if err != nil {
		return store.Scope{}, nil, err
	}
	t, err := s.DB.Begin(ctx, scope)
	if errors.Is(err, store.ErrUnauthorized) {
		// The creator's credential was rotated, revoked, expired or changed
		// authority after the link was made; the link does not outlive it.
		return store.Scope{}, nil, store.ErrShareUnavailable
	}
	return scope, t, err
}

// AdmitShareRetrieval checks a presented link secret and passcode and uses
// one download. Unknown links, wrong passcodes and links whose creator
// authority is gone are refused before any byte is read.
func (s *Service) AdmitShareRetrieval(ctx context.Context, tenant, partner, id, secret, passcode string) (*store.Share, string, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	_, t, err := s.shareTransaction(ctx, tenant, partner, id, secret)
	if err != nil {
		return nil, "", err
	}
	defer t.Tx.Rollback(ctx)
	share, retrieval, err := t.AdmitShareRetrieval(ctx, id, passcode)
	if err != nil {
		return nil, "", err
	}
	return share, retrieval, t.Tx.Commit(ctx)
}

// ShareStream is one open download through a share link.
type ShareStream struct {
	File      *store.File
	Name      string
	Reader    *RevisionReader
	ShareID   string
	Retrieval string
	// Offset is where this attempt begins: 0, or a resumed retrieval's
	// first byte.
	Offset  int64
	scope   store.Scope
	service *Service
	pkg     bool
}

// OpenShareStream spends an admitted retrieval's ticket and opens the bytes.
func (s *Service) OpenShareStream(ctx context.Context, tenant, partner, id, secret, retrieval string) (*ShareStream, error) {
	return s.OpenShareStreamFrom(ctx, tenant, partner, id, secret, retrieval, nil)
}

// ShareRange continues a share or package retrieval from Offset. A client
// can pin the exact file it started saving by setting SHA256.
type ShareRange struct {
	Offset int64
	SHA256 string
}

// OpenShareStreamFrom spends a fresh ticket from byte 0 or continues an
// interrupted retrieval within store.ResumeShareStream's limits.
func (s *Service) OpenShareStreamFrom(ctx context.Context, tenant, partner, id, secret, retrieval string, requested *ShareRange) (*ShareStream, error) {
	admission, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	scope, t, err := s.shareTransaction(admission, tenant, partner, id, secret)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(admission)
	state := "admitted"
	var offset int64
	if requested != nil {
		offset = requested.Offset
		if state, err = t.ShareRetrievalState(admission, id, retrieval); err != nil {
			return nil, err
		}
	}
	switch {
	case state == "admitted" && offset != 0:
		return nil, store.ErrShareRange
	case state == "admitted":
		err = t.StartShareStream(admission, id, retrieval)
	case state == "interrupted":
		err = t.ResumeShareStream(admission, id, retrieval, offset)
	default:
		err = store.ErrShareTicket
	}
	if err != nil {
		return nil, err
	}
	var fileID, name string
	if err = t.Tx.QueryRow(admission, `SELECT file_id::text,file_name FROM file_shares WHERE share_id=$1`, id).Scan(&fileID, &name); err != nil {
		return nil, err
	}
	if err = t.ShareReadable(admission, id, retrieval); err != nil {
		return nil, err
	}
	if err = t.FileAccessible(admission, fileID); err != nil {
		return nil, store.ErrShareUnavailable
	}
	f, err := t.File(admission, fileID)
	if err != nil {
		return nil, err
	}
	// A refusal rolls back the start or resume and its event together.
	if requested != nil && requested.SHA256 != "" && requested.SHA256 != f.SHA256 {
		return nil, store.ErrShareRange
	}
	if s.Disk == nil {
		return nil, ErrStorageIdentity
	}
	data, err := s.Disk.VerifiedContext(admission, Name(tenant, partner, f.ID), f.Size, f.SHA256)
	if err != nil {
		return nil, err
	}
	if err = t.Reauthorize(admission); err == nil {
		err = t.Tx.Commit(admission)
	}
	if err != nil {
		data.Close()
		return nil, err
	}
	reader := &RevisionReader{service: s, ctx: ctx, scope: scope, file: f, data: data, shareID: id, shareRetrieval: retrieval}
	return &ShareStream{File: f, Name: name, Reader: reader, ShareID: id, Retrieval: retrieval, Offset: offset, scope: scope, service: s}, nil
}

// Finish records the outcome with a fresh bounded context, so a client that
// hung up still leaves an "interrupted" record. sent counts the bytes this
// attempt wrote from its Offset.
func (r *ShareStream) Finish(sent int64) error {
	r.Reader.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if r.pkg {
		return r.service.DB.FinishPackageRetrieval(ctx, r.scope, r.ShareID, r.Retrieval, sent, r.File.Size)
	}
	return r.service.DB.FinishShareRetrieval(ctx, r.scope, r.ShareID, r.Retrieval, sent, r.File.Size)
}

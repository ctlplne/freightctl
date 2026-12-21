package custody

import (
	"context"
	"errors"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
)

// Guest-package retrieval follows share links: the link secret and passcode
// show this one package's list, then each member is admitted (one download
// used, a 60-second single-use ticket) and streamed as its verified immutable
// revision, with every bounded read rechecking the sender's credential, the
// approver's authority, file access and the package itself.

func (s *Service) packageTransaction(ctx context.Context, tenant, partner, id, secret string) (store.Scope, *store.Transaction, error) {
	digest, ok := secure.ShareSecretDigest(secret)
	if !ok {
		return store.Scope{}, nil, store.ErrPackageNotFound
	}
	scope, err := s.DB.PackageScope(ctx, tenant, partner, id, digest)
	if err != nil {
		return store.Scope{}, nil, err
	}
	t, err := s.DB.Begin(ctx, scope)
	if errors.Is(err, store.ErrUnauthorized) {
		// The sender's credential was rotated, revoked, expired or changed
		// authority after the package was made; the package does not outlive it.
		return store.Scope{}, nil, store.ErrShareUnavailable
	}
	return scope, t, err
}

// AdmitPackage checks a presented package link and passcode. Member 0 only
// lists the contents; a member number also uses one of its downloads.
func (s *Service) AdmitPackage(ctx context.Context, tenant, partner, id, secret, passcode string, member int) (*store.PackageContents, *store.PackageContentsMember, string, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	_, t, err := s.packageTransaction(ctx, tenant, partner, id, secret)
	if err != nil {
		return nil, nil, "", err
	}
	defer t.Tx.Rollback(ctx)
	contents, chosen, retrieval, err := t.AdmitPackage(ctx, id, passcode, member)
	if err != nil {
		return nil, nil, "", err
	}
	return contents, chosen, retrieval, t.Tx.Commit(ctx)
}

// OpenPackageStream spends an admitted member retrieval's ticket and opens
// the bytes.
func (s *Service) OpenPackageStream(ctx context.Context, tenant, partner, id, secret, retrieval string) (*ShareStream, error) {
	return s.OpenPackageStreamFrom(ctx, tenant, partner, id, secret, retrieval, nil)
}

// OpenPackageStreamFrom opens a member retrieval's bytes. A fresh ticket
// starts at byte 0; with resume, an interrupted retrieval continues from
// offset (store.ResumePackageStream), the same download, not another one.
func (s *Service) OpenPackageStreamFrom(ctx context.Context, tenant, partner, id, secret, retrieval string, requested *ShareRange) (*ShareStream, error) {
	admission, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	scope, t, err := s.packageTransaction(admission, tenant, partner, id, secret)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(admission)
	state := "admitted"
	var offset int64
	if requested != nil {
		offset = requested.Offset
		if state, err = t.PackageRetrievalState(admission, id, retrieval); err != nil {
			return nil, err
		}
	}
	var fileID, name string
	var size int64
	switch {
	case state == "admitted" && offset != 0:
		return nil, store.ErrShareRange
	case state == "admitted":
		fileID, name, size, err = t.StartPackageStream(admission, id, retrieval)
	case state == "interrupted":
		fileID, name, size, err = t.ResumePackageStream(admission, id, retrieval, offset)
	default:
		err = store.ErrShareTicket
	}
	if err != nil {
		return nil, err
	}
	if err = t.PackageReadable(admission, id, retrieval); err != nil {
		return nil, err
	}
	if err = t.FileAccessible(admission, fileID); err != nil {
		return nil, store.ErrShareUnavailable
	}
	f, err := t.File(admission, fileID)
	if err != nil {
		return nil, err
	}
	if f.Size != size {
		return nil, store.ErrShareUnavailable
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
	reader := &RevisionReader{service: s, ctx: ctx, scope: scope, file: f, data: data, packageID: id, packageRetrieval: retrieval}
	return &ShareStream{File: f, Name: name, Reader: reader, ShareID: id, Retrieval: retrieval, Offset: offset, scope: scope, service: s, pkg: true}, nil
}

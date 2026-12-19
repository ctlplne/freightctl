package custody

import (
	"context"
	"io"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/portability"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/ctlplne/freightctl/internal/vpath"
)

// RestorePortableFile accepts an independently verified member through ordinary
// create-only intake and attaches the archive provenance to that acceptance.
func (s *Service) RestorePortableFile(ctx context.Context, scope store.Scope, key, path string, member *portability.VerifiedFile) (*store.File, bool, error) {
	p, err := vpath.Canonical(path)
	if err != nil || p != path || p == "/" || vpath.ControlPath(p) || member == nil || !store.ValidID(member.Source().Revision.ID) {
		return nil, false, ErrInput
	}
	origin := member.Source()
	return s.accept(ctx, scope, key, origin.Revision.Size, origin.Revision.SHA256,
		contextReader{ctx, member.Bytes()}, acceptanceOptions{target: &UploadTarget{Path: path}, recovery: &origin})
}

// RestorePortableFileOver restores member as the next revision at path,
// replacing exactly previous: the revision this same restore put there one
// step earlier. Replaying a file's history this way rebuilds its revisions
// in their original order, each with its own audit link to its source
// revision. Anything else now at the path is refused (resource revision
// changed), never overwritten, and a rerun with the same key returns the
// original receipt, since the condition names the previous revision itself
// rather than the path's revision number at the time.
func (s *Service) RestorePortableFileOver(ctx context.Context, scope store.Scope, key, path string, member *portability.VerifiedFile, previous FileCondition) (*store.File, bool, error) {
	p, err := vpath.Canonical(path)
	if err != nil || p != path || p == "/" || vpath.ControlPath(p) || member == nil || !store.ValidID(member.Source().Revision.ID) ||
		!store.ValidID(previous.ID) || !digestPattern.MatchString(previous.SHA256) {
		return nil, false, ErrInput
	}
	origin := member.Source()
	target := &UploadTarget{Path: path, MatchFile: &previous}
	// A step already taken is reported, not judged again against the path
	// as it is now: later steps of the same history have moved it on, and
	// the conditional publish below would refuse its own earlier work.
	if prior, err := s.priorRestore(ctx, scope, key, origin, target); err != nil || prior != nil {
		return prior, prior != nil, err
	}
	return s.accept(ctx, scope, key, origin.Revision.Size, origin.Revision.SHA256,
		contextReader{ctx, member.Bytes()}, acceptanceOptions{target: target, recovery: &origin})
}

// priorRestore finds the receipt of an earlier restore under this key and
// exactly this meaning (the same bytes, path, condition and source link),
// rechecking only that the caller may still write and see it. A key reused
// with another meaning is a conflict, as ever.
func (s *Service) priorRestore(ctx context.Context, scope store.Scope, key string, origin portability.RecoverySource, target *UploadTarget) (*store.File, error) {
	if !keyPattern.MatchString(key) {
		return nil, ErrInput
	}
	t, err := s.DB.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	if err = t.Require("write"); err != nil {
		return nil, err
	}
	actual, err := vpath.Resolve(t.Root, target.Path)
	if err != nil {
		return nil, err
	}
	meaning := origin.BindMeaning(pathMeaning(origin.Revision.Size, origin.Revision.SHA256, actual, target))
	prior, err := t.Replay(ctx, key, meaning)
	if err != nil || prior == nil {
		return nil, err
	}
	if err = t.Reauthorize(ctx); err != nil {
		return nil, err
	}
	if err = t.FileReceiptAccessible(ctx, prior.ID); err != nil {
		return nil, err
	}
	return prior, t.Tx.Commit(ctx)
}

// PreparePortableFiles writes only to private staging. Its event records
// preparation of exact bytes and does not claim publication on the caller's disk.
func (s *Service) PreparePortableFiles(ctx context.Context, scope store.Scope, ids []string, output io.Writer) (*portability.Report, error) {
	ordered, err := portability.Selection(ids)
	if err != nil {
		return nil, err
	}
	tx, err := s.DB.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer tx.Tx.Rollback(ctx)
	if err = tx.Require("read"); err != nil {
		return nil, err
	}
	manifest := portability.Manifest{
		SchemaVersion: 1, Profile: portability.FilesProfile,
		SourceTenant: scope.Tenant, SourcePartner: scope.Partner,
		Files: make([]portability.File, 0, len(ordered)),
	}
	for _, id := range ordered {
		if err = tx.FileAccessible(ctx, id); err != nil {
			return nil, err
		}
		file, err := tx.File(ctx, id)
		if err != nil {
			return nil, err
		}
		manifest.Files = append(manifest.Files, portability.File{ID: file.ID, Size: file.Size, SHA256: file.SHA256})
	}
	if err = s.Disk.CheckIdentity(); err != nil {
		return nil, err
	}
	report, err := portability.WriteFiles(output, manifest, func(file portability.File) (io.ReadCloser, error) {
		handle, err := s.Disk.VerifiedContext(ctx, Name(scope.Tenant, scope.Partner, file.ID), file.Size, file.SHA256)
		if err != nil {
			return nil, err
		}
		return struct {
			io.Reader
			io.Closer
		}{contextReader{ctx, handle}, handle}, nil
	})
	if err != nil {
		return nil, err
	}
	if err = tx.Reauthorize(ctx); err != nil {
		return nil, err
	}
	if err = tx.Require("read"); err != nil {
		return nil, err
	}
	for _, id := range ordered {
		if err = tx.FileAccessible(ctx, id); err != nil {
			return nil, err
		}
	}
	_, err = tx.Append(ctx, "PortableFilesExportPrepared", secure.NewID(), struct {
		Files          []portability.File `json:"files"`
		ManifestSHA256 string             `json:"manifest_sha256"`
		ArchiveSHA256  string             `json:"archive_sha256"`
	}{Files: manifest.Files, ManifestSHA256: report.ManifestSHA256, ArchiveSHA256: report.ArchiveSHA256})
	if err != nil {
		return nil, err
	}
	if err = tx.Tx.Commit(ctx); err != nil {
		return nil, err
	}
	return report, nil
}

package custody

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/ctlplne/freightctl/internal/vpath"
)

type PathPage struct {
	Entries []store.PathEntry `json:"entries"`
	Next    string            `json:"next,omitempty"`
}
type UploadTarget struct {
	Path             string
	ExpectedRevision *int64
	Mode             *uint32
	Modified         *time.Time
	// Omit false so historical ordinary upload request meanings stay identical.
	RequireAbsent bool           `json:"require_absent,omitempty"`
	MatchFile     *FileCondition `json:"match_file,omitempty"`
}

// FileCondition names immutable custody,not just a reusable path revision.
type FileCondition struct {
	ID     string `json:"id"`
	SHA256 string `json:"sha256"`
}

func (s *Service) PathCommand(ctx context.Context, scope store.Scope, key string, command store.PathCommand) (*store.PathResult, error) {
	if command.Operation == "copy" {
		source, err := vpath.Canonical(command.Path)
		if err != nil {
			return nil, err
		}
		target, err := vpath.Canonical(command.Target)
		if err != nil {
			return nil, err
		}
		if source == target {
			return nil, store.ErrForbidden
		}
	}
	return s.pathCommand(ctx, scope, key, command, false)
}

// MakeDirectoryIfAbsent checks the current path under the namespace lock,
// including on receipt recovery. It never recreates a deleted original command.
func (s *Service) MakeDirectoryIfAbsent(ctx context.Context, scope store.Scope, key, virtual string) (*store.PathResult, error) {
	if !keyPattern.MatchString(key) {
		return nil, ErrInput
	}
	return s.pathCommand(ctx, scope, key, store.PathCommand{Operation: "mkdir", Path: virtual}, true)
}

func (s *Service) pathCommand(ctx context.Context, scope store.Scope, key string, command store.PathCommand, requireAbsent bool) (*store.PathResult, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	t, err := s.DB.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	if requireAbsent {
		if err = t.Require("write"); err != nil {
			return nil, err
		}
		canonical, err := vpath.Canonical(command.Path)
		if err != nil || canonical != command.Path || vpath.ControlPath(canonical) {
			return nil, vpath.ErrPath
		}
		if canonical == "/" {
			return nil, store.ErrExists
		}
		actual, err := vpath.Resolve(t.Root, canonical)
		if err != nil {
			return nil, err
		}
		if err = t.NamespaceLock(ctx); err != nil {
			return nil, err
		}
		if err = t.ParentWritable(ctx, actual); err != nil {
			return nil, err
		}
		if _, err = t.Entry(ctx, actual); err == nil {
			return nil, store.ErrExists
		} else if !errors.Is(err, store.ErrNotFound) {
			return nil, err
		}
	}
	if command.Operation == "publish" || command.Operation == "copy" {
		if err = t.Require("write"); err != nil {
			return nil, err
		}
		if err = t.Require("read"); err != nil {
			return nil, err
		}
		if command.Operation == "copy" && command.Replace {
			if err = t.Require("manage_paths"); err != nil {
				return nil, err
			}
		}
		if err = t.FileAccessible(ctx, command.FileID); err != nil {
			return nil, err
		}
		file, err := t.File(ctx, command.FileID)
		if err != nil {
			return nil, err
		}
		if err = s.verifyNamespacePublication(ctx, scope, file); err != nil {
			return nil, err
		}
	}
	if command.Operation == "copy_tree" || command.Operation == "copy_dir" {
		tree, err := t.PrepareTreeCopy(ctx, command)
		if err != nil {
			return nil, err
		}
		verified := make(map[string]bool)
		for _, entry := range tree {
			if entry.Kind != "file" || verified[entry.FileID] {
				continue
			}
			file, err := t.File(ctx, entry.FileID)
			if err != nil {
				return nil, err
			}
			if err = s.verifyNamespacePublication(ctx, scope, file); err != nil {
				return nil, err
			}
			verified[entry.FileID] = true
		}
	}
	result, err := t.ApplyPathCommand(ctx, key, command, s.NamespaceMaxEntries)
	if err != nil {
		return nil, err
	}
	if err = t.Reauthorize(ctx); err != nil {
		return nil, err
	}
	if err = t.Tx.Commit(ctx); err != nil {
		return nil, err
	}
	return result, nil
}

func (s *Service) verifyNamespacePublication(ctx context.Context, scope store.Scope, file *store.File) error {
	if s.Disk == nil {
		return store.ErrState
	}
	data, err := s.Disk.VerifiedContext(ctx, Name(scope.Tenant, scope.Partner, file.ID), file.Size, file.SHA256)
	if err != nil {
		return err
	}
	data.Close()
	return nil
}
func (s *Service) StatPath(ctx context.Context, scope store.Scope, virtual string) (*store.PathEntry, error) {
	t, err := s.DB.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	if err = t.Require("list"); err != nil {
		return nil, err
	}
	actual, err := vpath.Resolve(t.Root, virtual)
	if err != nil {
		return nil, err
	}
	if err = t.CheckAncestors(ctx, actual); err != nil {
		return nil, err
	}
	e, err := t.Entry(ctx, actual)
	if err != nil {
		return nil, err
	}
	view, err := t.EntryView(*e)
	if err != nil {
		return nil, err
	}
	if err = t.Reauthorize(ctx); err != nil {
		return nil, err
	}
	if err = t.Tx.Commit(ctx); err != nil {
		return nil, err
	}
	return &view, nil
}
func (s *Service) ListPath(ctx context.Context, scope store.Scope, virtual, after string, limit int) (*PathPage, error) {
	t, err := s.DB.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	actual, err := vpath.Resolve(t.Root, virtual)
	if err != nil {
		return nil, err
	}
	actualAfter := ""
	if after != "" {
		actualAfter, err = vpath.Resolve(t.Root, after)
		if err != nil {
			return nil, err
		}
	}
	entries, more, err := t.ListEntries(ctx, actual, actualAfter, limit)
	if err != nil {
		return nil, err
	}
	page := &PathPage{Entries: make([]store.PathEntry, 0, len(entries))}
	for _, entry := range entries {
		view, err := t.EntryView(entry)
		if err != nil {
			return nil, err
		}
		page.Entries = append(page.Entries, view)
	}
	if more {
		page.Next = page.Entries[len(page.Entries)-1].Path
	}
	if err = t.Reauthorize(ctx); err != nil {
		return nil, err
	}
	if err = t.Tx.Commit(ctx); err != nil {
		return nil, err
	}
	return page, nil
}
func (s *Service) DownloadPath(ctx context.Context, scope store.Scope, virtual string) (*store.File, *os.File, error) {
	t, err := s.DB.Begin(ctx, scope)
	if err != nil {
		return nil, nil, err
	}
	defer t.Tx.Rollback(ctx)
	if err = t.Require("read"); err != nil {
		return nil, nil, err
	}
	actual, err := vpath.Resolve(t.Root, virtual)
	if err != nil {
		return nil, nil, err
	}
	if err = t.CheckAncestors(ctx, actual); err != nil {
		return nil, nil, err
	}
	e, err := t.Entry(ctx, actual)
	if err != nil {
		return nil, nil, err
	}
	if e.Kind != "file" {
		return nil, nil, store.ErrState
	}
	if err = t.EntryMode(e, 4); err != nil {
		return nil, nil, err
	}
	f, data, err := s.openAuthorized(ctx, t, e.FileID)
	if err != nil {
		return nil, nil, err
	}
	if err = t.Tx.Commit(ctx); err != nil {
		data.Close()
		return nil, nil, err
	}
	return f, data, nil
}
func (s *Service) openAuthorized(ctx context.Context, t *store.Transaction, id string) (*store.File, *os.File, error) {
	if err := t.Require("read"); err != nil {
		return nil, nil, err
	}
	if err := t.FileAccessible(ctx, id); err != nil {
		return nil, nil, err
	}
	f, err := t.File(ctx, id)
	if err != nil {
		return nil, nil, err
	}
	data, err := s.Disk.VerifiedContext(ctx, Name(t.Scope.Tenant, t.Scope.Partner, f.ID), f.Size, f.SHA256)
	if err != nil {
		return nil, nil, err
	}
	if err = t.Reauthorize(ctx); err == nil {
		err = t.Require("read")
	}
	if err == nil {
		err = t.FileAccessible(ctx, id)
	}
	if err == nil {
		_, err = t.Append(ctx, "FileDownloadAuthorized", id, map[string]string{"sha256": f.SHA256, "protocol_session_id": t.Scope.SessionID})
	}
	if err != nil {
		data.Close()
		return nil, nil, err
	}
	return f, data, nil
}
func (s *Service) AcceptAt(ctx context.Context, scope store.Scope, key string, size int64, digest string, body io.Reader, target UploadTarget) (*store.File, bool, error) {
	if target.RequireAbsent && target.ExpectedRevision != nil {
		return nil, false, ErrInput
	}
	if target.MatchFile != nil && (target.RequireAbsent || target.ExpectedRevision != nil || !store.ValidID(target.MatchFile.ID) || !digestPattern.MatchString(target.MatchFile.SHA256)) {
		return nil, false, ErrInput
	}
	canonical, err := vpath.Canonical(target.Path)
	if err != nil || canonical == "/" || vpath.ControlPath(canonical) {
		return nil, false, vpath.ErrPath
	}
	target.Path = canonical
	if target.Modified != nil {
		normalized := target.Modified.UTC().Truncate(time.Microsecond)
		target.Modified = &normalized
	}
	return s.accept(ctx, scope, key, size, digest, body, acceptanceOptions{target: &target})
}
func pathMeaning(size int64, digest, actual string, target *UploadTarget) string {
	b, _ := json.Marshal(struct {
		Base, Actual string
		Target       UploadTarget
	}{store.Meaning(size, digest), actual, *target})
	return secure.Digest(b)
}
func targetCommand(target *UploadTarget, id string) store.PathCommand {
	command := store.PathCommand{Operation: "publish", Path: target.Path, FileID: id, ExpectedRevision: target.ExpectedRevision, Replace: target.ExpectedRevision != nil, Mode: target.Mode, Modified: target.Modified}
	if target.MatchFile != nil {
		command.ExpectedFileID = target.MatchFile.ID
	}
	return command
}
func prepareTarget(ctx context.Context, t *store.Transaction, target *UploadTarget) (string, error) {
	actual, err := vpath.Resolve(t.Root, target.Path)
	if err != nil {
		return "", err
	}
	if err = t.NamespaceLock(ctx); err != nil {
		return "", err
	}
	if err = t.ParentWritable(ctx, actual); err != nil {
		return "", err
	}
	old, err := t.Entry(ctx, actual)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return "", err
	}
	if target.MatchFile != nil {
		if err = t.Require("read"); err != nil {
			return "", err
		}
		if old == nil {
			return "", store.ErrRevision
		}
		if err = t.EntryMode(old, 6); err != nil {
			return "", err
		}
		if old.Kind != "file" {
			return "", ErrNamespaceFileProfile
		}
		if err = t.FileAccessible(ctx, old.FileID); err != nil {
			return "", err
		}
		file, err := t.File(ctx, old.FileID)
		if err != nil {
			return "", err
		}
		if file.ID != target.MatchFile.ID || file.SHA256 != target.MatchFile.SHA256 {
			return "", store.ErrRevision
		}
		if target.ExpectedRevision == nil {
			revision := old.Revision
			target.ExpectedRevision = &revision
		}
	}
	if old == nil {
		if target.ExpectedRevision != nil {
			return "", store.ErrRevision
		}
	} else {
		if old.Kind != "file" || target.ExpectedRevision == nil || *target.ExpectedRevision != old.Revision {
			return "", store.ErrRevision
		}
		if err = t.EntryMode(old, 2); err != nil {
			return "", err
		}
	}
	return actual, nil
}

// SearchPath finds entries below the folder virtual whose name contains
// query, showing each only where a listing of its folder would. Paths come
// back relative to the caller's root, like ListPath.
func (s *Service) SearchPath(ctx context.Context, scope store.Scope, virtual, query, after string, limit int) (*PathPage, error) {
	t, err := s.DB.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	actual, err := vpath.Resolve(t.Root, virtual)
	if err != nil {
		return nil, err
	}
	actualAfter := ""
	if after != "" {
		if actualAfter, err = vpath.Resolve(t.Root, after); err != nil {
			return nil, err
		}
	}
	entries, next, err := t.SearchEntries(ctx, actual, query, actualAfter, limit)
	if err != nil {
		return nil, err
	}
	page := &PathPage{Entries: make([]store.PathEntry, 0, len(entries))}
	for _, entry := range entries {
		view, err := t.EntryView(entry)
		if err != nil {
			return nil, err
		}
		page.Entries = append(page.Entries, view)
	}
	if next != "" {
		if page.Next, err = vpath.Relative(t.Root, next); err != nil {
			return nil, err
		}
	}
	if err = t.Reauthorize(ctx); err != nil {
		return nil, err
	}
	return page, t.Tx.Commit(ctx)
}

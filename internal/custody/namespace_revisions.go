package custody

import (
	"context"
	"time"

	"github.com/ctlplne/freightctl/internal/store"
	"github.com/ctlplne/freightctl/internal/vpath"
)

// EntryRevisionLimit bounds one revision history answer.
const EntryRevisionLimit = 100

// EntryRevisionHistory is a file's published revisions at its path, newest
// first, as the reading account may see them: the entry as it is now (path
// relative to the account's root, owner, mode), then each revision with
// who published it and whether its bytes still exist.
type EntryRevisionHistory struct {
	Profile   string                `json:"profile"`
	Entry     store.PathEntry       `json:"entry"`
	Revisions []store.EntryRevision `json:"revisions"`
	Truncated bool                  `json:"truncated"`
}

// ReadEntryRevisions lists the revisions published at a file path. It needs
// the same authority as reading the file: the read permission, the path
// inside the account's root, every folder above it, and the file's own
// read bit. A folder has no revisions to list.
func (s *Service) ReadEntryRevisions(ctx context.Context, scope store.Scope, virtual string) (*EntryRevisionHistory, error) {
	canonical, err := vpath.Canonical(virtual)
	if err != nil || canonical != virtual || vpath.ControlPath(canonical) {
		return nil, vpath.ErrPath
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	t, err := s.DB.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	if err = t.Require("read"); err != nil {
		return nil, err
	}
	actual, err := vpath.Resolve(t.Root, canonical)
	if err != nil {
		return nil, err
	}
	// Writers hold this key exclusively; a reader shares it, so the list is
	// one consistent moment.
	if _, err = t.Tx.Exec(ctx, `SELECT pg_advisory_xact_lock_shared(hashtextextended($1,0))`, scope.Tenant+":"+scope.Partner+":namespace-v1"); err != nil {
		return nil, err
	}
	if err = t.CheckAncestors(ctx, actual); err != nil {
		return nil, err
	}
	entry, err := t.Entry(ctx, actual)
	if err != nil {
		return nil, err
	}
	if entry.Kind != "file" {
		return nil, store.ErrState
	}
	if err = t.EntryMode(entry, 4); err != nil {
		return nil, err
	}
	revisions, truncated, err := t.EntryRevisions(ctx, entry, EntryRevisionLimit)
	if err != nil {
		return nil, err
	}
	view, err := t.EntryView(*entry)
	if err != nil {
		return nil, err
	}
	return &EntryRevisionHistory{Profile: "namespace-revisions-v1", Entry: view, Revisions: revisions, Truncated: truncated}, t.Tx.Commit(ctx)
}

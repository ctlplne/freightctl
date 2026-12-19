package store

import (
	"context"
	"time"
)

// EntryRevision is one publication at a file's namespace entry: the
// revision it made current, when and by which account, and whether its
// bytes still exist.
//
// ELI5: a path is like a shelf label, and each upload to it puts a new box
// on the shelf while the older boxes stay in the back room. This is the
// list of boxes the label has pointed at, newest first, with who put each
// one there. A box whose contents retention threw away keeps its size and
// SHA-256 as evidence; its bytes are gone.
type EntryRevision struct {
	EntryRevision int64     `json:"entry_revision"`
	RevisionID    string    `json:"revision_id"`
	SizeBytes     int64     `json:"size_bytes"`
	SHA256        string    `json:"sha256"`
	PublishedAt   time.Time `json:"published_at"`
	PublishedBy   string    `json:"published_by"`
	Current       bool      `json:"current"`
	BytesDeleted  bool      `json:"bytes_deleted"`
}

// EntryRevisions lists at most limit of the revisions published at a file
// entry, newest first, and says whether older ones were left out. The
// caller has already authorized reading the entry.
func (t *Transaction) EntryRevisions(ctx context.Context, e *PathEntry, limit int) ([]EntryRevision, bool, error) {
	if e == nil || e.Kind != "file" || !ValidID(e.ID) || limit < 1 || limit > 1000 {
		return nil, false, ErrState
	}
	rows, err := t.Tx.Query(ctx, `SELECT v.revision,v.file_id::text,f.size_bytes,f.sha256,e.happened_at,e.actor_id::text,v.file_id=n.file_id,
 EXISTS(SELECT 1 FROM file_deletions d WHERE d.file_id=v.file_id)
 FROM namespace_revisions v
 JOIN namespace_entries n ON (n.tenant_id,n.partner_id,n.entry_id)=(v.tenant_id,v.partner_id,v.entry_id)
 JOIN files f ON (f.tenant_id,f.partner_id,f.file_id)=(v.tenant_id,v.partner_id,v.file_id)
 JOIN events e ON (e.tenant_id,e.partner_id,e.event_id)=(v.tenant_id,v.partner_id,v.published_event_id)
 WHERE v.tenant_id=$1 AND v.partner_id=$2 AND v.entry_id=$3 ORDER BY v.revision DESC LIMIT $4`, t.Scope.Tenant, t.Scope.Partner, e.ID, limit+1)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	out := []EntryRevision{}
	for rows.Next() {
		var r EntryRevision
		if err = rows.Scan(&r.EntryRevision, &r.RevisionID, &r.SizeBytes, &r.SHA256, &r.PublishedAt, &r.PublishedBy, &r.Current, &r.BytesDeleted); err != nil {
			return nil, false, err
		}
		r.PublishedAt = r.PublishedAt.UTC()
		out = append(out, r)
	}
	if err = rows.Err(); err != nil {
		return nil, false, err
	}
	// Only the newest publication can be the current one: a revision
	// published at this path again later is current there, not here.
	for i := 1; i < len(out); i++ {
		out[i].Current = false
	}
	truncated := len(out) > limit
	if truncated {
		out = out[:limit]
	}
	return out, truncated, nil
}

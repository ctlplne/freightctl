package custody

import (
	"context"
	"errors"
	"fmt"
	"io/fs"

	"github.com/ctlplne/freightctl/internal/store"
)

// ErrDeletionIncomplete means at least one recorded object is still present
// after removal; the deletion stays "removing" and can be resumed.
var ErrDeletionIncomplete = errors.New("custody object still present after removal")

// remove unlinks one flat custody object. An already-absent object counts as
// removed, so a resumed deletion converges.
func (d *Disk) remove(name string) (err error) {
	defer d.heal(&err)
	if !validName(name) {
		return errors.New("invalid custody identity")
	}
	return d.unlink(name)
}

func (d *Disk) absent(name string) (_ bool, err error) {
	defer d.heal(&err)
	if !validName(name) {
		return false, errors.New("invalid custody identity")
	}
	_, err = d.root().Lstat(name)
	if errors.Is(err, fs.ErrNotExist) {
		return true, nil
	}
	return false, err
}

// DeleteFile removes a file's bytes under the retention rules: phase one
// records the deletion (refusing a legal hold, an unexpired minimum period
// or a file still in use), then every recorded object is unlinked and the
// directory synced, and phase two stamps the deletion only after each object
// is confirmed absent. Calling it again resumes an interrupted deletion.
//
// What remains: the file row (size, SHA-256, acceptance event), receipts and
// the journal, as evidence. Backups taken earlier still hold the bytes until
// their own retention ends; storage that copies on write or remaps blocks may
// keep physical remnants, so this is logical deletion, not secure erasure.
func (s *Service) DeleteFile(ctx context.Context, scope store.Scope, key, file, reason string) (*store.RetentionResult, error) {
	r, err := s.DB.StartFileDeletion(ctx, scope, key, file, reason)
	if err != nil {
		return nil, err
	}
	if r.Deletion == nil {
		return nil, store.ErrIsolation
	}
	if r.Deletion.State == "deleted" {
		return r, nil
	}
	d, err := s.DB.CompleteFileDeletion(ctx, scope, file, func(objects []store.RetentionObject) error {
		if err := s.Disk.CheckIdentity(); err != nil {
			return err
		}
		for _, o := range objects {
			if err := ctx.Err(); err != nil {
				return err
			}
			if err := s.Disk.remove(Name(scope.Tenant, scope.Partner, o.ObjectID)); err != nil {
				return err
			}
		}
		if err := s.Disk.sync(); err != nil {
			return err
		}
		for _, o := range objects {
			gone, err := s.Disk.absent(Name(scope.Tenant, scope.Partner, o.ObjectID))
			if err != nil {
				return err
			}
			if !gone {
				return ErrDeletionIncomplete
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	r.Deletion = d
	return r, nil
}

// SweepResult names the files whose bytes are gone now, and why others stay.
type SweepResult struct {
	Deleted []string          `json:"deleted"`
	Skipped map[string]string `json:"skipped"`
}

// SweepExpiredFiles finishes deletions that were interrupted and then deletes
// files whose policy expiry has passed, up to limit in all, each through
// DeleteFile. Held and in-use files are not candidates; one that becomes held
// or used between listing and deletion is skipped and reported, never forced.
// One file that cannot go does not keep the others; its error comes at the
// end.
func (s *Service) SweepExpiredFiles(ctx context.Context, scope store.Scope, keyPrefix string, limit int) (*SweepResult, error) {
	if len(keyPrefix) < 1 || len(keyPrefix) > 64 {
		return nil, store.ErrRetentionInput
	}
	// Half of the places at most, so that some which cannot be finished
	// leave room for the others.
	due, err := s.DB.InterruptedDeletions(ctx, scope, max(1, limit/2))
	if err != nil {
		return nil, err
	}
	if room := limit - len(due); room > 0 {
		ids, err := s.DB.ExpiredFiles(ctx, scope, room)
		if err != nil {
			return nil, err
		}
		for _, id := range ids {
			due = append(due, store.InterruptedDeletion{FileID: id, Reason: "retention_expired"})
		}
	}
	out := &SweepResult{Deleted: []string{}, Skipped: map[string]string{}}
	var failed error
	for _, d := range due {
		id := d.FileID
		if _, err = s.DeleteFile(ctx, scope, keyPrefix+":"+id, id, d.Reason); err != nil {
			var busy *store.InUseError
			switch {
			case errors.As(err, &busy):
				out.Skipped[id] = busy.Reason
			case errors.Is(err, store.ErrLegalHold):
				out.Skipped[id] = "legal_hold"
			case errors.Is(err, store.ErrRetentionPeriod):
				out.Skipped[id] = "retention_period"
			case errors.Is(err, store.ErrLimit):
				out.Skipped[id] = "too_many_copies"
			case errors.Is(err, ErrDeletionIncomplete):
				out.Skipped[id] = "bytes_still_present"
			case ctx.Err() != nil, errors.Is(err, store.ErrUnauthorized), errors.Is(err, store.ErrForbidden), store.IsDatabaseUnreachable(err):
				return out, err
			default: // this file's own trouble, such as a damaged disk block
				failed = errors.Join(failed, fmt.Errorf("file %s: %w", id, err))
			}
			continue
		}
		out.Deleted = append(out.Deleted, id)
	}
	return out, failed
}

// ReapplyResult reports one outcome per ledger entry: deleted, resumed (an
// interrupted deletion finished), already_deleted, absent (no such file
// here), digest_mismatch (this file ID names other bytes, so nothing is
// touched), or legal_hold, retention_period or in_use_<reason> when the
// ordinary deletion rules refuse.
type ReapplyResult struct {
	Outcomes map[string]string `json:"outcomes"`
	Deleted  int               `json:"deleted"`
}

// ReapplyDeletions deletes again, after a whole-system restore, the files a
// deletion ledger names. Think of it as re-sending the shredding orders after
// the filing cabinet was restored from an old copy: each order names the
// exact document by size and SHA-256, and goes through the same shredder
// rules (holds, retention period, files in use) as the first time.
func (s *Service) ReapplyDeletions(ctx context.Context, scope store.Scope, keyPrefix string, entries []store.DeletionLedgerEntry) (*ReapplyResult, error) {
	if len(keyPrefix) < 1 || len(keyPrefix) > 64 || len(entries) > 100000 {
		return nil, store.ErrRetentionInput
	}
	seen := map[string]bool{}
	for _, e := range entries {
		if !store.ValidID(e.FileID) || seen[e.FileID] || len(e.SHA256) != 64 || e.Size < 0 {
			return nil, store.ErrRetentionInput
		}
		seen[e.FileID] = true
	}
	out := &ReapplyResult{Outcomes: map[string]string{}}
	for _, e := range entries {
		if err := ctx.Err(); err != nil {
			return out, err
		}
		view, err := s.DB.FileRetention(ctx, scope, e.FileID)
		switch {
		case errors.Is(err, store.ErrNotFound):
			out.Outcomes[e.FileID] = "absent"
			continue
		case err != nil:
			return out, err
		case view.State == "deleted":
			out.Outcomes[e.FileID] = "already_deleted"
			continue
		case view.SHA256 != e.SHA256 || view.Size != e.Size:
			out.Outcomes[e.FileID] = "digest_mismatch"
			continue
		}
		outcome := "deleted"
		if view.State == "removing" {
			outcome = "resumed"
		}
		if _, err = s.DeleteFile(ctx, scope, keyPrefix+":"+e.FileID, e.FileID, "operator"); err != nil {
			var busy *store.InUseError
			switch {
			case errors.As(err, &busy):
				out.Outcomes[e.FileID] = "in_use_" + busy.Reason
			case errors.Is(err, store.ErrLegalHold):
				out.Outcomes[e.FileID] = "legal_hold"
			case errors.Is(err, store.ErrRetentionPeriod):
				out.Outcomes[e.FileID] = "retention_period"
			default:
				return out, err
			}
			continue
		}
		out.Outcomes[e.FileID] = outcome
		out.Deleted++
	}
	return out, nil
}

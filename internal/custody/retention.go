package custody

import (
	"context"
	"errors"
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
	if err := d.root().Remove(name); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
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

// SweepExpiredFiles deletes up to limit files whose policy expiry has
// passed, each through DeleteFile with reason retention_expired. Held and
// in-use files are not candidates; one that becomes held or used between
// listing and deletion is skipped and reported, never forced.
type SweepResult struct {
	Deleted []string          `json:"deleted"`
	Skipped map[string]string `json:"skipped"`
}

func (s *Service) SweepExpiredFiles(ctx context.Context, scope store.Scope, keyPrefix string, limit int) (*SweepResult, error) {
	if len(keyPrefix) < 1 || len(keyPrefix) > 64 {
		return nil, store.ErrRetentionInput
	}
	ids, err := s.DB.ExpiredFiles(ctx, scope, limit)
	if err != nil {
		return nil, err
	}
	out := &SweepResult{Deleted: []string{}, Skipped: map[string]string{}}
	for _, id := range ids {
		if _, err = s.DeleteFile(ctx, scope, keyPrefix+":"+id, id, "retention_expired"); err != nil {
			var busy *store.InUseError
			switch {
			case errors.As(err, &busy):
				out.Skipped[id] = busy.Reason
			case errors.Is(err, store.ErrLegalHold):
				out.Skipped[id] = "legal_hold"
			case errors.Is(err, store.ErrRetentionPeriod):
				out.Skipped[id] = "retention_period"
			default:
				return out, err
			}
			continue
		}
		out.Deleted = append(out.Deleted, id)
	}
	return out, nil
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

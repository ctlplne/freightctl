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
func (d *Disk) remove(name string) error {
	if !validName(name) {
		return errors.New("invalid custody identity")
	}
	if err := d.root.Remove(name); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

func (d *Disk) absent(name string) (bool, error) {
	if !validName(name) {
		return false, errors.New("invalid custody identity")
	}
	_, err := d.root.Lstat(name)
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

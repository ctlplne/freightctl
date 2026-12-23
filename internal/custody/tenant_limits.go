package custody

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"sort"

	"github.com/ctlplne/freightctl/internal/protectedfs"
)

// A single tenant can have a limit of its own, larger or smaller than what
// the general rule gives everybody. The operator sets it in PostgreSQL. But
// some forty commands write files here, and what holds for one of them must
// hold for all, also for those that store something while no database
// transaction is at hand.
//
// So every server copies the limits into a small file beside the tally, like
// the notice at the cellar door: whoever brings something reads it there,
// under the lock taken for the tally anyway. The file is only a copy. If it
// is lost or unreadable, the general rule applies until a server writes it
// anew, which each does when it starts and twice a minute.
const (
	LimitsName    = ".freightctl-tenant-limits"
	newLimitsName = ".freightctl-tenant-limits-new"
	limitsFormat  = "freightctl-tenant-limits-v1"
	limitsBound   = 64 << 20
)

// TenantLimit is one tenant's own limit; 0 leaves the general rule in force.
type TenantLimit struct {
	Tenant  string `json:"tenant_id"`
	Bytes   int64  `json:"max_bytes,omitempty"`
	Objects int64  `json:"max_objects,omitempty"`
}

type limitsFile struct {
	Format  string        `json:"format"`
	Tenants []TenantLimit `json:"tenants"`
}

// limitsSeen remembers the file as this process last read it.
type limitsSeen struct {
	file fs.FileInfo
	own  map[string]TenantLimit
}

func encodeLimits(limits []TenantLimit) ([]byte, error) {
	limits = append([]TenantLimit{}, limits...)
	sort.Slice(limits, func(i, j int) bool { return limits[i].Tenant < limits[j].Tenant })
	for i, l := range limits {
		if len(l.Tenant) != 36 || l.Bytes < 0 || l.Objects < 0 || i > 0 && limits[i-1].Tenant == l.Tenant {
			return nil, errors.New("tenant limits need one line per tenant without negative numbers")
		}
	}
	data, err := json.Marshal(limitsFile{Format: limitsFormat, Tenants: limits})
	if err == nil && len(data) > limitsBound {
		err = errors.New("too many tenant limits")
	}
	return data, err
}

// decodeLimits reads the copy back. One that is not whole counts as none.
func decodeLimits(data []byte) map[string]TenantLimit {
	var f limitsFile
	if json.Unmarshal(data, &f) != nil || f.Format != limitsFormat {
		return nil
	}
	own := make(map[string]TenantLimit, len(f.Tenants))
	for _, l := range f.Tenants {
		if l.Bytes < 0 || l.Objects < 0 {
			return nil
		}
		own[l.Tenant] = l
	}
	return own
}

func readLimits(root *os.Root) ([]byte, fs.FileInfo, error) {
	f, err := root.Open(LimitsName)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	if err = protectedfs.ValidateFile(f); err != nil {
		return nil, nil, err
	}
	st, err := f.Stat()
	if err != nil {
		return nil, nil, err
	}
	data, err := io.ReadAll(io.LimitReader(f, limitsBound))
	return data, st, err
}

// ownLimits says which tenants have a limit of their own. The caller holds
// the tally's lock, or works on storage that has none.
func (h *tallyHandle) ownLimits(root *os.Root) (map[string]TenantLimit, error) {
	st, err := root.Lstat(LimitsName)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if seen := h.limits.file; seen != nil && os.SameFile(seen, st) && seen.ModTime().Equal(st.ModTime()) && seen.Size() == st.Size() {
		return h.limits.own, nil
	}
	data, st, err := readLimits(root)
	if err != nil {
		return nil, err
	}
	h.limits = limitsSeen{file: st, own: decodeLimits(data)}
	return h.limits.own, nil
}

// SetTenantLimits makes these the only tenants with a limit of their own,
// for every process that uses this storage, and says whether that changed
// anything.
func (d *Disk) SetTenantLimits(limits []TenantLimit) (changed bool, err error) {
	defer d.heal(&err)
	if err = d.CheckIdentity(); err != nil {
		return false, err
	}
	data, err := encodeLimits(limits)
	if err != nil {
		return false, err
	}
	err = d.tallied(false, func(*ledger) error {
		root := d.root()
		now, _, err := readLimits(root)
		if err == nil && bytes.Equal(now, data) || errors.Is(err, fs.ErrNotExist) && len(limits) == 0 {
			return nil
		}
		// A server that died here may have left its half-written one.
		if err = root.Remove(newLimitsName); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		f, err := protectedfs.CreateAt(root, newLimitsName)
		if err != nil {
			return err
		}
		if _, err = f.Write(data); err == nil {
			err = f.Sync()
		}
		if err = errors.Join(err, f.Close()); err == nil {
			err = root.Rename(newLimitsName, LimitsName)
		}
		if err != nil {
			return errors.Join(err, root.Remove(newLimitsName))
		}
		changed = true
		return nil
	})
	return changed, err
}

// shareOf says how much one tenant may hold of a store of maximum bytes and
// limit objects, and whether that is less than everything.
func shareOf(own TenantLimit, percent, maximum, limit int64) (bytes, objects int64, limited bool) {
	bytes, objects = part(maximum, percent), max(1, part(limit, percent))
	if own.Bytes > 0 {
		bytes = own.Bytes
	}
	if own.Objects > 0 {
		objects = own.Objects
	}
	return bytes, objects, bytes < maximum || objects < limit
}

// Fullness says how much of what this tenant may hold it does hold: 1 is
// all of it. A tenant that may hold everything the store takes has no limit
// of its own to come near to, and the answer is 0.
func (d *Disk) Fullness(u TenantUse, maximum int64) float64 {
	bytes, objects, limited := shareOf(TenantLimit{Bytes: u.MaxBytes, Objects: u.MaxObjects}, d.tenantPercent(), maximum, d.objectLimit())
	if !limited {
		return 0
	}
	return max(float64(u.Bytes)/float64(max(1, bytes)), float64(u.Objects)/float64(objects))
}

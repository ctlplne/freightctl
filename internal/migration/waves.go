package migration

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"sort"
	"strings"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/store"
)

// ManifestDigest is the SHA-256 of the manifest as written: the wave record
// binds that exact inventory.
func ManifestDigest(raw []byte) string { return secure.Digest(raw) }

// RecordWave writes the finished copy into PostgreSQL once.
func RecordWave(ctx context.Context, db *store.Store, scope store.Scope, m *Manifest, raw []byte) (*store.MigrationWave, error) {
	return db.RecordMigrationWave(ctx, scope, store.MigrationWave{ID: m.Wave, SourceAddress: m.Address, SourceUser: m.User, SourceHost: m.HostPin,
		SourceRoot: m.Root, Target: m.Target, ManifestSHA256: ManifestDigest(raw), Copied: m.Copied + m.Already, Refused: m.Refused, Bytes: m.Bytes})
}

// ErrNotIdentical means the comparison found differences, so the wave
// cannot be cut over until they are resolved.
var ErrNotIdentical = errors.New("the incumbent and the copy differ; resolve the comparison's differences before cutting over")

// ErrManifestMismatch means the manifest is not the one the wave recorded.
var ErrManifestMismatch = errors.New("this manifest is not the one recorded for the wave")

func loadWave(ctx context.Context, db *store.Store, scope store.Scope, m *Manifest, raw []byte, state string) (*store.MigrationWave, error) {
	w, err := db.MigrationWaveStatus(ctx, scope, m.Wave)
	if err != nil {
		return nil, err
	}
	if w.ManifestSHA256 != ManifestDigest(raw) {
		return nil, ErrManifestMismatch
	}
	if w.State != state {
		return nil, store.ErrState
	}
	return w, nil
}

// CutOver compares the incumbent and the copy once more and, only when they
// are identical, records the wave as in effect with that comparison's
// digest. The comparison is returned either way.
func CutOver(ctx context.Context, svc *custody.Service, scope store.Scope, src SFTPSource, m *Manifest, raw []byte) (*Comparison, []byte, *store.MigrationWave, error) {
	if _, err := loadWave(ctx, svc.DB, scope, m, raw, "copied"); err != nil {
		return nil, nil, nil, err
	}
	c, err := Compare(ctx, svc, scope, src, m)
	if err != nil {
		return nil, nil, nil, err
	}
	report, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return nil, nil, nil, err
	}
	report = append(report, '\n')
	if len(c.Differences) != 0 {
		return c, report, nil, ErrNotIdentical
	}
	w, err := svc.DB.CutOverMigrationWave(ctx, scope, m.Wave, secure.Digest(report))
	return c, report, w, err
}

// Returned is one file of a rollback.
type Returned struct {
	Path    string `json:"path"`
	SHA256  string `json:"sha256,omitempty"`
	Size    int64  `json:"size_bytes"`
	Outcome string `json:"outcome"`
}

// Rollback is what undoing a cut-over did.
type Rollback struct {
	Schema    int        `json:"schema_version"`
	Wave      string     `json:"wave_id"`
	Returned  int        `json:"returned"`
	Conflicts int        `json:"conflicts"`
	Files     []Returned `json:"files"`
	Finished  time.Time  `json:"finished"`
}

// RollBack carries back to the incumbent every file that appeared under
// the wave's target after the copy (it is not in the manifest), at the same
// relative path, never replacing a file the incumbent has, and checks each
// one by reading it back. A copied file that was replaced in freightctl
// after the copy cannot go back without overwriting the incumbent's own
// file, so it is a conflict. Only with no conflicts is the wave recorded as
// rolled back.
func RollBack(ctx context.Context, svc *custody.Service, scope store.Scope, src SFTPSource, m *Manifest, raw []byte) (*Rollback, []byte, *store.MigrationWave, error) {
	if _, err := loadWave(ctx, svc.DB, scope, m, raw, "cut_over"); err != nil {
		return nil, nil, nil, err
	}
	copied := map[string]Item{}
	for _, it := range m.Items {
		if it.FileID != "" {
			copied[it.Target] = it
		}
	}
	files, err := walkTarget(ctx, svc, scope, m.Target)
	if err != nil {
		return nil, nil, nil, err
	}
	r := &Rollback{Schema: 1, Wave: m.Wave, Files: []Returned{}}
	for _, e := range files {
		rel := strings.TrimPrefix(e.Path, strings.TrimSuffix(m.Target, "/")+"/")
		ret := Returned{Path: rel, Size: e.Size}
		if it, ok := copied[e.Path]; ok {
			if it.FileID == e.FileID {
				continue // still the copied file: the incumbent has it
			}
			ret.Outcome = "conflict_changed_after_copy"
			r.Conflicts++
			r.Files = append(r.Files, ret)
			continue
		}
		file, body, err := svc.DownloadPath(ctx, scope, e.Path)
		if err != nil {
			return nil, nil, nil, err
		}
		ret.SHA256 = file.SHA256
		outcome, err := src.put(ctx, rel, body, file.Size, file.SHA256)
		body.Close()
		if err != nil {
			return nil, nil, nil, err
		}
		ret.Outcome = outcome
		if outcome == "returned" || outcome == "already_returned" {
			r.Returned++
		} else {
			r.Conflicts++
		}
		r.Files = append(r.Files, ret)
	}
	r.Finished = time.Now().UTC()
	report, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return nil, nil, nil, err
	}
	report = append(report, '\n')
	if r.Conflicts != 0 {
		return r, report, nil, ErrNotIdentical
	}
	w, err := svc.DB.RollBackMigrationWave(ctx, scope, m.Wave, r.Returned, secure.Digest(report))
	return r, report, w, err
}

// walkTarget lists every file under a custody folder, depth first.
func walkTarget(ctx context.Context, svc *custody.Service, scope store.Scope, root string) ([]store.PathEntry, error) {
	var out []store.PathEntry
	queue := []string{root}
	for len(queue) > 0 {
		folder := queue[0]
		queue = queue[1:]
		after := ""
		for {
			page, err := svc.ListPath(ctx, scope, folder, after, 500)
			if err != nil {
				return nil, err
			}
			for _, e := range page.Entries {
				if e.Deleted {
					continue
				}
				switch e.Kind {
				case "directory", "dir":
					queue = append(queue, e.Path)
				case "file":
					out = append(out, e)
				}
				if len(out) > 100000 {
					return nil, fmt.Errorf("more than 100000 files under %s", root)
				}
			}
			if page.Next == "" {
				break
			}
			after = page.Next
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out, nil
}

// put writes one file back to the incumbent. It never replaces a file: an
// existing file with exactly these bytes is already_returned, any other is
// conflict_present_at_source. The written file is read back and must hash
// to the expected digest.
func (src SFTPSource) put(ctx context.Context, rel string, body io.Reader, size int64, digest string) (string, error) {
	client, stream, err := src.open(ctx)
	if err != nil {
		return "", err
	}
	defer stream.Close()
	defer client.Close()
	name := path.Join(src.Root, rel)
	readBack := func() (string, int64, error) {
		f, err := client.Open(name)
		if err != nil {
			return "", 0, err
		}
		defer f.Close()
		h := secure.NewDigest()
		n, err := io.Copy(h, io.LimitReader(f, size+1))
		return fmt.Sprintf("%x", h.Sum(nil)), n, err
	}
	if st, err := client.Lstat(name); err == nil {
		if !st.Mode().IsRegular() {
			return "conflict_present_at_source", nil
		}
		got, n, err := readBack()
		if err != nil {
			return "", err
		}
		if got == digest && n == size {
			return "already_returned", nil
		}
		return "conflict_present_at_source", nil
	}
	if err = client.MkdirAll(path.Dir(name)); err != nil {
		return "", err
	}
	f, err := client.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL)
	if err != nil {
		return "", err
	}
	n, err := io.Copy(f, io.LimitReader(body, size+1))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil || n != size {
		return "", fmt.Errorf("writing %s back: %v (%d of %d bytes)", rel, err, n, size)
	}
	got, n, err := readBack()
	if err != nil || got != digest || n != size {
		return "", fmt.Errorf("%s did not read back as the bytes sent", rel)
	}
	return "returned", nil
}

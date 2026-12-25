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
	"unicode/utf8"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/delivery"
	"github.com/ctlplne/freightctl/internal/egress"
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

// RecordComparison files a comparison of the wave in PostgreSQL: its
// counts, every file it found different, and the SHA-256 of the report as
// written, so the browser and HTTPS can show what was compared. purpose is
// "check" for migration-compare-sftp and "cut_over" for the comparison a
// cut-over takes. raw is the wave's manifest as written. Recording the same
// report again returns the first record (replayed).
func RecordComparison(ctx context.Context, db *store.Store, scope store.Scope, purpose string, raw []byte, c *Comparison, report []byte) (*store.MigrationComparison, bool, error) {
	record := store.MigrationComparison{Wave: c.Wave, Purpose: purpose, ReportSHA256: secure.Digest(report), Identical: c.Identical, CheckedAt: c.Checked}
	differences := make([]store.MigrationDifference, 0, len(c.Differences))
	for _, d := range c.Differences {
		switch d.Status {
		case "source_changed":
			record.SourceChanged++
		case "target_changed":
			record.TargetChanged++
		case "new_at_source":
			record.NewAtSource++
		case "gone_from_source":
			record.GoneFromSource++
		case "not_copied":
			record.NotCopied++
		}
		differences = append(differences, store.MigrationDifference{Path: recordedPath(d.Path), Status: d.Status, Source: d.Source, Copied: d.Copied})
	}
	return db.RecordMigrationComparison(ctx, scope, ManifestDigest(raw), record, differences)
}

// recordedPath is a source path as the JSON report shows it: an incumbent
// may name files with bytes that are not UTF-8, which the report writes as
// U+FFFD, and PostgreSQL text holds neither those bytes nor NUL.
func recordedPath(p string) string {
	var b strings.Builder
	for i := 0; i < len(p); {
		r, size := utf8.DecodeRuneInString(p[i:])
		if (r == utf8.RuneError && size == 1) || r == 0 {
			r = utf8.RuneError // as encoding/json writes each invalid byte
		}
		b.WriteRune(r)
		i += size
	}
	return b.String()
}

// CutOver compares the incumbent and the copy once more and records that
// comparison. Only when it found every file identical does it record the
// wave as in effect with that comparison's digest; PostgreSQL refuses a
// cut-over that names no recorded identical comparison of the wave. The
// comparison is returned either way.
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
	if _, _, err = RecordComparison(ctx, svc.DB, scope, "cut_over", raw, c, report); err != nil {
		return c, report, nil, err
	}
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
	Schema    int    `json:"schema_version"`
	Wave      string `json:"wave_id"`
	Returned  int    `json:"returned"`
	Conflicts int    `json:"conflicts"`
	// Deleted counts copied files that were deleted in freightctl after the
	// copy and, with carry-deletions, are now gone from the incumbent too.
	Deleted  int        `json:"deleted_at_source"`
	Files    []Returned `json:"files"`
	Finished time.Time  `json:"finished"`
}

// RollbackOptions choose what a rollback carries back besides new files.
type RollbackOptions struct {
	// CarryDeletions removes from the incumbent each copied file that was
	// deleted in freightctl after the copy, but only while the incumbent
	// still holds exactly the copied bytes. Without it such files are only
	// listed (deleted_in_freightctl_kept_at_source) and stay at the source.
	CarryDeletions bool
}

// RollBack carries back to the incumbent every file that appeared under
// the wave's target after the copy (it is not in the manifest), at the same
// relative path, never replacing a file the incumbent has, and checks each
// one by reading it back. A copied file that was replaced in freightctl
// after the copy cannot go back without overwriting the incumbent's own
// file, so it is a conflict. A copied file deleted in freightctl after the
// copy is listed; with CarryDeletions it is also removed from the incumbent
// when the incumbent still holds exactly the copied bytes, and anything else
// there is a conflict. Only with no conflicts is the wave recorded as rolled
// back, with the report's digest binding every listed file.
func RollBack(ctx context.Context, svc *custody.Service, scope store.Scope, src SFTPSource, m *Manifest, raw []byte, options RollbackOptions) (*Rollback, []byte, *store.MigrationWave, error) {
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
	// Copied files no longer in freightctl: a partner may have taken and
	// deleted one during the cut-over. Left at the incumbent, it would
	// reappear there after the rollback and could be taken twice.
	present := make(map[string]bool, len(files))
	for _, e := range files {
		present[e.Path] = true
	}
	gone := make([]Item, 0)
	for target, it := range copied {
		if !present[target] {
			gone = append(gone, it)
		}
	}
	sort.Slice(gone, func(i, j int) bool { return gone[i].Target < gone[j].Target })
	for _, it := range gone {
		rel := strings.TrimPrefix(it.Target, strings.TrimSuffix(m.Target, "/")+"/")
		ret := Returned{Path: rel, SHA256: it.SHA256, Size: it.Size, Outcome: "deleted_in_freightctl_kept_at_source"}
		if options.CarryDeletions {
			outcome, err := src.remove(ctx, rel, it.Size, it.SHA256, m.Wave)
			if err != nil {
				return nil, nil, nil, err
			}
			ret.Outcome = outcome
			if outcome == "deleted_at_source" || outcome == "already_deleted_at_source" {
				r.Deleted++
			} else {
				r.Conflicts++
			}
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

// sizeDiffers says whether a file could not be read because it is longer or
// shorter than expected.
func sizeDiffers(err error) bool {
	return errors.Is(err, delivery.ErrRemoteGrew) || errors.Is(err, io.ErrUnexpectedEOF)
}

// remove takes one copied file away from the incumbent, only while it still
// holds exactly the copied bytes. The file is first renamed to a private
// name beside it, so a writer racing the check cannot have its own newer
// file removed: the bytes checked are the bytes deleted. A file that no
// longer matches is renamed back and reported as a conflict.
func (src SFTPSource) remove(ctx context.Context, rel string, size int64, digest, wave string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, delivery.AttemptLimit(size))
	defer cancel()
	client, stream, err := delivery.OpenSFTP(egress.Configured(ctx), src.Destination)
	if err != nil {
		return "", err
	}
	defer stream.Close()
	defer client.Close()
	name := path.Join(src.Root, rel)
	st, err := client.Lstat(name)
	if errors.Is(err, os.ErrNotExist) {
		return "already_deleted_at_source", nil
	}
	if err != nil {
		return "", err
	}
	if !st.Mode().IsRegular() {
		return "conflict_present_at_source", nil
	}
	aside := path.Join(path.Dir(name), ".freightctl-rollback-"+wave[:8]+"-"+secure.NewID()[:8])
	if err = client.Rename(name, aside); err != nil {
		return "", fmt.Errorf("setting %s aside: %w", rel, err)
	}
	f, err := client.Open(aside)
	if err != nil {
		return "", err
	}
	got, err := delivery.ReadExactly(stream, f, size, nil, ctx.Err)
	f.Close()
	if err != nil && !sizeDiffers(err) {
		return "", err
	}
	if got != digest {
		if err = client.Rename(aside, name); err != nil {
			return "", fmt.Errorf("%s changed at the incumbent and could not be put back from %s: %w", rel, path.Base(aside), err)
		}
		return "conflict_changed_at_source", nil
	}
	if err = client.Remove(aside); err != nil {
		return "", err
	}
	if _, err = client.Lstat(aside); !errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("%s is still at the incumbent after removal", rel)
	}
	return "deleted_at_source", nil
}

// put writes one file back to the incumbent. It never replaces a file: an
// existing file with exactly these bytes is already_returned, any other is
// conflict_present_at_source. The written file is read back and must hash
// to the expected digest.
func (src SFTPSource) put(ctx context.Context, rel string, body io.Reader, size int64, digest string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, delivery.AttemptLimit(size))
	defer cancel()
	client, stream, err := delivery.OpenSFTP(egress.Configured(ctx), src.Destination)
	if err != nil {
		return "", err
	}
	defer stream.Close()
	defer client.Close()
	name := path.Join(src.Root, rel)
	// readBack is "" for a file of another size.
	readBack := func() (string, error) {
		f, err := client.Open(name)
		if err != nil {
			return "", err
		}
		defer f.Close()
		got, err := delivery.ReadExactly(stream, f, size, nil, ctx.Err)
		if sizeDiffers(err) {
			return "", nil
		}
		return got, err
	}
	if st, err := client.Lstat(name); err == nil {
		if !st.Mode().IsRegular() {
			return "conflict_present_at_source", nil
		}
		got, err := readBack()
		if err != nil {
			return "", err
		}
		if got == digest {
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
	n, err := f.ReadFromWithConcurrency(io.LimitReader(body, size+1), 0)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil || n != size {
		return "", fmt.Errorf("writing %s back: %v (%d of %d bytes)", rel, err, n, size)
	}
	got, err := readBack()
	if err != nil || got != digest {
		return "", fmt.Errorf("%s did not read back as the bytes sent", rel)
	}
	return "returned", nil
}

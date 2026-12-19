package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"sort"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/portability"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/ctlplne/freightctl/internal/vpath"
)

// An estate's files travel beside its estate archive: every current file
// under a folder, packed into as many ordinary file bundles as the bundle
// bounds need (64 revisions or 1 GiB each), plus estate-files.json, which
// names each file's path, revision, length and SHA-256 and the bundle that
// holds it. Like moving house with numbered boxes and one inventory sheet:
// the boxes are plain USTAR archives anyone can open with tar, and the
// sheet says where each item goes in the new home.
const (
	estateFilesProfile       = "freightctl-estate-files-v1"
	estateFilesHistory       = "freightctl-estate-files-v2"
	estateFilesManifest      = "estate-files.json"
	maxEstateFiles           = 64 * 1024
	maxEstateFilesSheetBytes = 32 << 20
)

type estateFilesSheet struct {
	SchemaVersion int                `json:"schema_version"`
	Profile       string             `json:"profile"`
	SourceTenant  string             `json:"source_tenant_id"`
	SourcePartner string             `json:"source_partner_id"`
	Root          string             `json:"root"`
	Bundles       []estateFileBundle `json:"bundles"`
	Files         []estateFile       `json:"files"`
}

type estateFileBundle struct {
	Name   string `json:"name"`
	SHA256 string `json:"archive_sha256"`
	Files  int    `json:"files"`
	Bytes  int64  `json:"payload_bytes"`
}

type estateFile struct {
	Path       string `json:"path"`
	RevisionID string `json:"revision_id"`
	Bytes      int64  `json:"size_bytes"`
	SHA256     string `json:"sha256"`
	Bundle     string `json:"bundle"`
	// With --history (freightctl-estate-files-v2): who owns the file and its
	// mode, who published the current revision and when, and every earlier
	// revision, oldest first. Account IDs are the source's; they are
	// provenance, never identities in the destination.
	Owner            string           `json:"owner_actor_id,omitempty"`
	Mode             *uint32          `json:"mode,omitempty"`
	PublishedAt      *time.Time       `json:"published_at,omitempty"`
	PublishedBy      string           `json:"published_by,omitempty"`
	History          []estateRevision `json:"history,omitempty"`
	HistoryTruncated bool             `json:"history_truncated,omitempty"`
}

// estateRevision is one earlier revision of a file. A revision whose bytes
// retention deleted has no bundle: its size and SHA-256 stay as evidence.
type estateRevision struct {
	RevisionID   string    `json:"revision_id"`
	Bytes        int64     `json:"size_bytes"`
	SHA256       string    `json:"sha256"`
	PublishedAt  time.Time `json:"published_at"`
	PublishedBy  string    `json:"published_by"`
	BytesDeleted bool      `json:"bytes_deleted,omitempty"`
	Bundle       string    `json:"bundle,omitempty"`
}

type estateFilesSelectors struct {
	tenant, partner, token, dsn, storage *string
}

func estateFilesFlags(name string) (*flag.FlagSet, estateFilesSelectors) {
	f := flag.NewFlagSet(name, flag.ContinueOnError)
	f.SetOutput(io.Discard)
	return f, estateFilesSelectors{
		tenant:  f.String("tenant", "", "tenant UUID"),
		partner: f.String("partner", "", "partner UUID"),
		token:   f.String("token-file", ".private/partner.token", "protected token"),
		dsn:     f.String("dsn-file", ".private/pg-runtime.dsn", "protected runtime database reference"),
		storage: f.String("storage", ".private/custody", "existing private custody root"),
	}
}

func (s estateFilesSelectors) open(ctx context.Context) (*store.Store, *custody.Disk, store.Scope, error) {
	if !store.ValidID(*s.tenant) || !store.ValidID(*s.partner) {
		return nil, nil, store.Scope{}, portability.ErrBundle
	}
	secret, err := secure.ReadSecret(*s.token, 64)
	if err != nil {
		return nil, nil, store.Scope{}, err
	}
	scope := store.Scope{Tenant: *s.tenant, Partner: *s.partner, TokenHash: secure.Digest(secret.Bytes)}
	secret.Close()
	db, err := store.Open(ctx, *s.dsn)
	if err != nil {
		return nil, nil, store.Scope{}, err
	}
	disk, err := custody.OpenExisting(*s.storage)
	if err != nil {
		db.Pool.Close()
		return nil, nil, store.Scope{}, err
	}
	return db, disk, scope, nil
}

// runEstateFilesExport writes every current file under --root into numbered
// bundles in a new private directory, with the inventory sheet last.
func runEstateFilesExport(args []string, output, stderr io.Writer) error {
	f, sel := estateFilesFlags("estate-files-export")
	root := f.String("root", "/", "the folder whose files to export, with everything below it")
	progress := f.Bool("progress", false, "report on standard error, after each bundle, how many files and bytes are packed")
	history := f.Bool("history", false, "also pack every earlier revision of each file, with who published it and when, and each file's owner and mode (freightctl-estate-files-v2)")
	out := f.String("output-dir", "", "a new, empty, private directory for the bundles and estate-files.json")
	const usage = "freightctl estate-files-export --tenant <uuid> --partner <uuid> --output-dir <new private dir> [--root /] [--history] [--progress] [--token-file <token>] [--dsn-file <dsn>] [--storage <custody root>]"
	if err := f.Parse(args); err != nil || f.NArg() != 0 || *out == "" {
		return errors.New(usage)
	}
	start, err := vpath.Canonical(*root)
	if err != nil {
		return portability.ErrBundle
	}
	if entries, err := os.ReadDir(*out); err != nil || len(entries) != 0 {
		return errors.New("estate-files-export needs an existing, empty, private output directory")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Hour)
	defer cancel()
	db, disk, scope, err := sel.open(ctx)
	if err != nil {
		return err
	}
	defer db.Pool.Close()
	defer disk.Close()
	service := custody.Service{DB: db, Disk: disk}

	// Walk the folder breadth-first, a page at a time, keeping current files.
	var files []estateFile
	pending := []string{start}
	for len(pending) > 0 {
		dir := pending[0]
		pending = pending[1:]
		after := ""
		for {
			page, err := service.ListPath(ctx, scope, dir, after, 1000)
			if err != nil {
				return err
			}
			for _, e := range page.Entries {
				switch {
				case e.Deleted:
				case e.Kind == "file" && e.FileID != "":
					if len(files) == maxEstateFiles {
						return fmt.Errorf("more than %d files under %s: export its folders separately", maxEstateFiles, start)
					}
					if e.Size > portability.MaxPayloadBytes {
						return fmt.Errorf("%s is larger than one bundle holds (1 GiB); move it with a resumable download instead", e.Path)
					}
					files = append(files, estateFile{Path: e.Path, RevisionID: e.FileID, Bytes: e.Size})
				case e.Kind == "dir":
					pending = append(pending, e.Path)
				}
			}
			if page.Next == "" {
				break
			}
			after = page.Next
		}
	}
	if len(files) == 0 {
		return errors.New("no files under " + start)
	}
	sort.Slice(files, func(i, j int) bool { return files[i].Path < files[j].Path })
	// What goes into the bundles: every current revision and, with
	// --history, every earlier revision whose bytes still exist, each
	// paired with where its bundle and checked SHA-256 are written back.
	// A revision is packed once, however many places name it (two paths
	// sharing it, or a path that published it again).
	type reference struct {
		want           string // an earlier revision's recorded SHA-256 the bundle must match
		sha256, bundle *string
	}
	type packed struct {
		id    string
		bytes int64
		refs  []reference
	}
	var items []packed
	index := map[string]int{}
	add := func(id string, bytes int64, r reference) {
		if i, ok := index[id]; ok {
			items[i].refs = append(items[i].refs, r)
			return
		}
		index[id] = len(items)
		items = append(items, packed{id: id, bytes: bytes, refs: []reference{r}})
	}
	for i := range files {
		file := &files[i]
		if *history {
			h, err := service.ReadEntryRevisions(ctx, scope, file.Path)
			if err != nil {
				return fmt.Errorf("read the revisions of %s: %w", file.Path, err)
			}
			if len(h.Revisions) == 0 || h.Revisions[0].RevisionID != file.RevisionID || !h.Revisions[0].Current {
				return fmt.Errorf("%s changed while it was exported: export again", file.Path)
			}
			mode, at := h.Entry.Mode, h.Revisions[0].PublishedAt
			file.Owner, file.Mode, file.PublishedAt, file.PublishedBy, file.HistoryTruncated = h.Entry.Owner, &mode, &at, h.Revisions[0].PublishedBy, h.Truncated
			for j := len(h.Revisions) - 1; j > 0; j-- {
				r := h.Revisions[j]
				file.History = append(file.History, estateRevision{RevisionID: r.RevisionID, Bytes: r.SizeBytes, SHA256: r.SHA256, PublishedAt: r.PublishedAt, PublishedBy: r.PublishedBy, BytesDeleted: r.BytesDeleted})
			}
			for j := range file.History {
				earlier := &file.History[j]
				if earlier.BytesDeleted {
					continue
				}
				if earlier.Bytes > portability.MaxPayloadBytes {
					return fmt.Errorf("an earlier revision of %s is larger than one bundle holds (1 GiB)", file.Path)
				}
				add(earlier.RevisionID, earlier.Bytes, reference{want: earlier.SHA256, sha256: &earlier.SHA256, bundle: &earlier.Bundle})
			}
		}
		add(file.RevisionID, file.Bytes, reference{sha256: &file.SHA256, bundle: &file.Bundle})
	}
	if len(items) > maxEstateFiles {
		return fmt.Errorf("more than %d revisions under %s: export its folders separately", maxEstateFiles, start)
	}

	// Pack them greedily into bundles within the bundle bounds.
	directory, err := os.OpenRoot(*out)
	if err != nil {
		return err
	}
	defer directory.Close()
	sheet := estateFilesSheet{SchemaVersion: 1, Profile: estateFilesProfile, SourceTenant: scope.Tenant, SourcePartner: scope.Partner, Root: start}
	unit := "files"
	if *history {
		sheet.SchemaVersion, sheet.Profile, unit = 2, estateFilesHistory, "revisions"
	}
	for first := 0; first < len(items); {
		last, payload := first, int64(0)
		for last < len(items) && last-first < portability.MaxFiles && payload+items[last].bytes <= portability.MaxPayloadBytes {
			payload += items[last].bytes
			last++
		}
		name := fmt.Sprintf("files-%04d.tar", len(sheet.Bundles)+1)
		ids := make([]string, 0, last-first)
		for _, item := range items[first:last] {
			ids = append(ids, item.id)
		}
		var report *portability.Report
		stage, err := stageProtectedOutputAt(ctx, directory, ".freightctl-estate-files-", "bundle", func(w io.Writer) error {
			var err error
			report, err = service.PreparePortableFiles(ctx, scope, ids, w)
			return err
		})
		if err != nil {
			return err
		}
		if err = stage.publish(filepath.Join(*out, name)); err != nil {
			return err
		}
		digests := map[string]portability.File{}
		for _, m := range report.Manifest.Files {
			digests[m.ID] = m
		}
		for _, item := range items[first:last] {
			m, ok := digests[item.id]
			if !ok || m.Size != item.bytes {
				return errors.New("a bundle does not hold the revision the folder listed")
			}
			for _, r := range item.refs {
				if r.want != "" && m.SHA256 != r.want {
					return errors.New("a bundle does not hold the bytes a file's history recorded")
				}
				*r.sha256, *r.bundle = m.SHA256, name
			}
		}
		sheet.Bundles = append(sheet.Bundles, estateFileBundle{Name: name, SHA256: report.ArchiveSHA256, Files: last - first, Bytes: report.PayloadBytes})
		first = last
		if *progress {
			var packed int64
			for _, b := range sheet.Bundles {
				packed += b.Bytes
			}
			fmt.Fprintf(stderr, "estate-files-export: %d of %d %s packed in %d bundles, %d bytes\n", last, len(items), unit, len(sheet.Bundles), packed)
		}
	}
	sheet.Files = files
	data, err := json.MarshalIndent(sheet, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	stage, err := stageProtectedOutputAt(ctx, directory, ".freightctl-estate-files-", "inventory", func(w io.Writer) error {
		_, err := w.Write(data)
		return err
	})
	if err != nil {
		return err
	}
	if err = stage.publish(filepath.Join(*out, estateFilesManifest)); err != nil {
		return err
	}
	var payload int64
	for _, b := range sheet.Bundles {
		payload += b.Bytes
	}
	return json.NewEncoder(output).Encode(map[string]any{"manifest": estateFilesManifest, "manifest_sha256": secure.Digest(data),
		"files": len(files), "bundles": len(sheet.Bundles), "payload_bytes": payload})
}

// estateFilesOutcome is one file's restore result.
type estateFilesOutcome struct {
	Path       string                  `json:"path"`
	Outcome    string                  `json:"outcome"`
	RevisionID string                  `json:"revision_id,omitempty"`
	Acceptance string                  `json:"acceptance,omitempty"`
	History    []estateRevisionOutcome `json:"history,omitempty"`
}

// estateRevisionOutcome is what the restore did with one earlier revision.
type estateRevisionOutcome struct {
	SourceRevisionID string `json:"source_revision_id"`
	RevisionID       string `json:"revision_id,omitempty"`
	Outcome          string `json:"outcome"`
}

// runEstateFilesRestore puts every file of an estate-files export at the
// same path (or below --destination-root) through ordinary intake. Each
// file's command key comes from the sheet's SHA-256 and its path, so a run
// cut short is finished by running again, and repeated files are replayed.
func runEstateFilesRestore(args []string, output, stderr io.Writer) error {
	f, sel := estateFilesFlags("estate-files-restore")
	in := f.String("input-dir", "", "the directory estate-files-export wrote")
	progress := f.Bool("progress", false, "report on standard error, at most every two seconds and when done, how many files are restored")
	destination := f.String("destination-root", "/", "the folder to restore the export's folder into")
	// The same destination bounds, and defaults, as bundle-restore.
	maxFile := f.Int64("max-file-bytes", 64<<20, "destination file budget")
	maxStored := f.Int64("max-stored-bytes", 1<<30, "destination custody quota")
	maxEntries := f.Int("namespace-max-entries", 10000, "destination namespace quota")
	const usage = "freightctl estate-files-restore --tenant <uuid> --partner <uuid> --input-dir <export dir> [--destination-root /] [--max-file-bytes N] [--max-stored-bytes N] [--namespace-max-entries N] [--token-file <token>] [--dsn-file <dsn>] [--storage <custody root>]"
	if err := f.Parse(args); err != nil || f.NArg() != 0 || *in == "" {
		return errors.New(usage)
	}
	if *maxFile < 1 || *maxFile > portability.MaxPayloadBytes || *maxStored < *maxFile || *maxEntries < 1 {
		return custody.ErrInput
	}
	target, err := vpath.Canonical(*destination)
	if err != nil {
		return portability.ErrBundle
	}
	directory, err := os.OpenRoot(*in)
	if err != nil {
		return err
	}
	defer directory.Close()
	raw, err := readEstateFile(directory, estateFilesManifest, maxEstateFilesSheetBytes)
	if err != nil {
		return err
	}
	var sheet estateFilesSheet
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&sheet) != nil || !(sheet.SchemaVersion == 1 && sheet.Profile == estateFilesProfile || sheet.SchemaVersion == 2 && sheet.Profile == estateFilesHistory) ||
		len(sheet.Files) == 0 || len(sheet.Files) > maxEstateFiles {
		return portability.ErrBundle
	}
	for _, file := range sheet.Files {
		// A v1 sheet carries no history; a v2 sheet's history is complete.
		if sheet.SchemaVersion == 1 && (len(file.History) > 0 || file.Owner != "" || file.Mode != nil || file.PublishedAt != nil || file.PublishedBy != "" || file.HistoryTruncated) {
			return portability.ErrBundle
		}
		for _, r := range file.History {
			if !store.ValidID(r.RevisionID) || len(r.SHA256) != 64 || r.Bytes < 0 || r.BytesDeleted != (r.Bundle == "") {
				return portability.ErrBundle
			}
		}
	}
	sheetSHA := secure.Digest(raw)
	bundles := map[string]estateFileBundle{}
	for _, b := range sheet.Bundles {
		if filepath.Base(b.Name) != b.Name || len(b.SHA256) != 64 {
			return portability.ErrBundle
		}
		bundles[b.Name] = b
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Hour)
	defer cancel()
	db, disk, scope, err := sel.open(ctx)
	if err != nil {
		return err
	}
	defer db.Pool.Close()
	defer disk.Close()
	service := custody.Service{DB: db, Disk: disk, MaxFile: *maxFile, MaxStored: *maxStored, NamespaceMaxEntries: *maxEntries}

	made := map[string]bool{"/": true}
	ensureFolder := func(dir string) error {
		var chain []string
		for d := dir; !made[d]; d = path.Dir(d) {
			chain = append(chain, d)
		}
		for i := len(chain) - 1; i >= 0; i-- {
			if _, err := service.StatPath(ctx, scope, chain[i]); err != nil {
				key := "estate-files-dir:" + sheetSHA[:16] + ":" + secure.Digest([]byte(chain[i]))[:32]
				if _, err = service.PathCommand(ctx, scope, key, store.PathCommand{Operation: "mkdir", Path: chain[i]}); err != nil {
					return fmt.Errorf("make folder %s: %w", chain[i], err)
				}
			}
			made[chain[i]] = true
		}
		return nil
	}
	var outcomes []estateFilesOutcome
	refused := 0
	counts := map[string]int{}
	var reported time.Time
	report := func(done int) {
		if *progress && (done == len(sheet.Files) || time.Since(reported) >= 2*time.Second) {
			reported = time.Now()
			fmt.Fprintf(stderr, "estate-files-restore: %d of %d files done, %d refused\n", done, len(sheet.Files), refused)
		}
	}
	for i, file := range sheet.Files {
		if i > 0 {
			report(i)
		}
		relative, ok := cutPathPrefix(file.Path, sheet.Root)
		_, known := bundles[file.Bundle]
		if !ok || !known || !store.ValidID(file.RevisionID) || len(file.SHA256) != 64 {
			return portability.ErrBundle
		}
		destinationPath := path.Join(target, relative)
		outcome := estateFilesOutcome{Path: destinationPath}
		// restore puts one revision at the path: the first through ordinary
		// restore, each later one replacing exactly the revision the step
		// before put there. The verified member reads from its bundle, so
		// the bundle stays open until that revision is restored.
		restore := func(step int, bundleName, revisionID string, size int64, digest string, previous *custody.FileCondition) (*store.File, bool, string) {
			bundle, known := bundles[bundleName]
			if !known {
				return nil, false, "refused: the bundle is missing"
			}
			archive, err := directory.Open(bundle.Name)
			if err != nil {
				return nil, false, "refused: the bundle is missing"
			}
			defer archive.Close()
			info, err := archive.Stat()
			if err != nil {
				return nil, false, "refused: the bundle is unreadable"
			}
			member, err := portability.VerifySelectedFile(archive, info.Size(), bundle.SHA256, revisionID)
			if err != nil {
				return nil, false, "refused: the bundle does not match its recorded SHA-256"
			}
			if src := member.Source(); src.Revision.Size != size || src.Revision.SHA256 != digest || src.Tenant != sheet.SourceTenant || src.Partner != sheet.SourcePartner {
				return nil, false, "refused: the bundle's file is not the one the inventory lists"
			}
			if step == 0 {
				if err = ensureFolder(path.Dir(destinationPath)); err != nil {
					return nil, false, "refused: " + err.Error()
				}
			}
			key := "estate-files:" + sheetSHA[:16] + ":" + secure.Digest([]byte(destinationPath))[:32]
			if sheet.SchemaVersion == 2 {
				key = "estate-files:" + sheetSHA[:16] + ":" + secure.Digest([]byte(destinationPath + "\n" + fmt.Sprint(step) + "\n" + revisionID))[:32]
			}
			var restored *store.File
			var replayed bool
			if previous == nil {
				restored, replayed, err = service.RestorePortableFile(ctx, scope, key, destinationPath, member)
			} else {
				restored, replayed, err = service.RestorePortableFileOver(ctx, scope, key, destinationPath, member, *previous)
			}
			if err != nil {
				return nil, false, "refused: " + err.Error()
			}
			return restored, replayed, ""
		}
		var previous *custody.FileCondition
		step := 0
		for _, earlier := range file.History {
			result := estateRevisionOutcome{SourceRevisionID: earlier.RevisionID}
			if earlier.BytesDeleted {
				result.Outcome = "bytes_deleted_at_source"
				outcome.History = append(outcome.History, result)
				continue
			}
			restored, replayed, refusal := restore(step, earlier.Bundle, earlier.RevisionID, earlier.Bytes, earlier.SHA256, previous)
			step++
			if refusal != "" {
				result.Outcome = refusal
				outcome.History = append(outcome.History, result)
				outcome.Outcome = "refused: an earlier revision was refused"
				break
			}
			result.Outcome, result.RevisionID = "restored", restored.ID
			if replayed {
				result.Outcome = "replayed"
			}
			outcome.History = append(outcome.History, result)
			previous = &custody.FileCondition{ID: restored.ID, SHA256: restored.SHA256}
		}
		if outcome.Outcome == "" {
			restored, replayed, refusal := restore(step, file.Bundle, file.RevisionID, file.Bytes, file.SHA256, previous)
			if refusal != "" {
				outcome.Outcome = refusal
			} else {
				outcome.Outcome, outcome.RevisionID, outcome.Acceptance = "restored", restored.ID, custody.Acceptance(restored)
				if replayed {
					outcome.Outcome = "replayed"
				}
			}
		}
		if outcome.Outcome != "restored" && outcome.Outcome != "replayed" {
			refused++
			counts["refused"]++
		} else {
			counts[outcome.Outcome]++
		}
		outcomes = append(outcomes, outcome)
	}
	report(len(sheet.Files))
	summary := map[string]any{"manifest_sha256": sheetSHA, "counts": counts, "files": outcomes}
	if err = json.NewEncoder(output).Encode(summary); err != nil {
		return err
	}
	if refused > 0 {
		return fmt.Errorf("%d of %d files were refused; see the report", refused, len(sheet.Files))
	}
	return nil
}

// cutPathPrefix returns p relative to root ("/" for root itself).
func cutPathPrefix(p, root string) (string, bool) {
	if root == "/" {
		return p, path.IsAbs(p)
	}
	if p == root {
		return "/", true
	}
	if len(p) > len(root) && p[:len(root)] == root && p[len(root)] == '/' {
		return p[len(root):], true
	}
	return "", false
}

// readEstateFile reads one regular file of at most limit bytes from root.
func readEstateFile(root *os.Root, name string, limit int64) ([]byte, error) {
	file, err := root.Open(name)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, portability.ErrBundle
	}
	return data, nil
}

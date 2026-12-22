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
	"slices"
	"sort"
	"strings"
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
	estateFilesProfile = "freightctl-estate-files-v1"
	estateFilesHistory = "freightctl-estate-files-v2"
	// v3 adds each file's and folder's account group, so a restore never
	// opens a group's entry to every account.
	estateFilesGroups = "freightctl-estate-files-v3"
	// v4 adds each revision's active legal holds (their case references)
	// and whether the export could read them, so a restore places them on
	// the restored files instead of silently letting them go.
	estateFilesHolds    = "freightctl-estate-files-v4"
	estateFilesManifest = "estate-files.json"
	maxEstateFiles      = 64 * 1024
	// maxEstateFileHolds bounds the active legal holds one revision lists;
	// the export refuses more rather than write a sheet the restore refuses.
	maxEstateFileHolds       = 1024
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
	// Folders, with --history (v2): every folder below the root, with its
	// owner and mode, so empty folders and private folders come back too.
	Folders []estateFolder `json:"folders,omitempty"`
	// LegalHolds (v4) is "included" when the export read every revision's
	// legal holds, or "not_read" when its account may not read them (root
	// admin, inspect or audit_read): then the sheet lists none, and the
	// destination must learn of any holds from the source another way.
	LegalHolds string `json:"legal_holds,omitempty"`
}

// estateFolder is one folder below an export's root. Its owner is the
// source's account ID, provenance until --accounts maps it.
type estateFolder struct {
	Path  string `json:"path"`
	Owner string `json:"owner_actor_id"`
	Mode  uint32 `json:"mode"`
	Group string `json:"group_id,omitempty"`
}

// estateFolderOutcome is one folder's restore result: restored (it is in
// place, made now or before) or refused, with what happened to its mode
// and owner.
type estateFolderOutcome struct {
	Path       string            `json:"path"`
	Outcome    string            `json:"outcome"`
	Attributes *estateAttributes `json:"attributes,omitempty"`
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
	// Group (v3) is the source account group the entry names, if any.
	Group string `json:"group_id,omitempty"`
	// LegalHolds (v4) are the case references of the current revision's
	// active legal holds, sorted.
	LegalHolds []string `json:"legal_holds,omitempty"`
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
	// LegalHolds (v4) are this revision's active legal holds' case
	// references, sorted.
	LegalHolds []string `json:"legal_holds,omitempty"`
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
	history := f.Bool("history", false, "also pack every earlier revision of each file, with who published it and when, its legal holds, and each file's and folder's owner, mode and account group (freightctl-estate-files-v4)")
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
	var folders []estateFolder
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
					if *history {
						if len(folders) == maxEstateFiles {
							return fmt.Errorf("more than %d folders under %s: export its folders separately", maxEstateFiles, start)
						}
						folders = append(folders, estateFolder{Path: e.Path, Owner: e.Owner, Mode: e.Mode, Group: e.Group})
					}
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
	// holdsOf reads a revision's active legal holds; an account that may not
	// read holds is noted once and none are listed.
	holdsRead, holdsAsked := "included", 0
	holdsOf := func(revision string) ([]string, error) {
		if holdsRead != "included" {
			return nil, nil
		}
		holdsAsked++
		view, err := db.FileRetention(ctx, scope, revision)
		if errors.Is(err, store.ErrForbidden) {
			// Authority lost part way through would leave some holds listed
			// and others not: the export fails instead.
			if holdsAsked > 1 {
				return nil, errors.New("this account's authority changed while it read legal holds: export again")
			}
			holdsRead = "not_read"
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
		var refs []string
		for _, hold := range view.Holds {
			if hold.ReleasedAt == nil {
				refs = append(refs, hold.CaseReference)
			}
		}
		slices.Sort(refs)
		if refs = slices.Compact(refs); len(refs) > maxEstateFileHolds {
			return nil, fmt.Errorf("more than %d active legal holds on one revision", maxEstateFileHolds)
		}
		return refs, nil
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
			file.Group = h.Entry.Group
			for j := len(h.Revisions) - 1; j > 0; j-- {
				r := h.Revisions[j]
				file.History = append(file.History, estateRevision{RevisionID: r.RevisionID, Bytes: r.SizeBytes, SHA256: r.SHA256, PublishedAt: r.PublishedAt, PublishedBy: r.PublishedBy, BytesDeleted: r.BytesDeleted})
			}
			if file.LegalHolds, err = holdsOf(file.RevisionID); err != nil {
				return fmt.Errorf("read the legal holds of %s: %w", file.Path, err)
			}
			for j := range file.History {
				earlier := &file.History[j]
				if earlier.BytesDeleted {
					continue
				}
				if earlier.LegalHolds, err = holdsOf(earlier.RevisionID); err != nil {
					return fmt.Errorf("read the legal holds of an earlier revision of %s: %w", file.Path, err)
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
		sheet.SchemaVersion, sheet.Profile, unit = 4, estateFilesHolds, "revisions"
		sheet.LegalHolds = holdsRead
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
	sort.Slice(folders, func(i, j int) bool { return folders[i].Path < folders[j].Path })
	sheet.Folders = folders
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
	Attributes *estateAttributes       `json:"attributes,omitempty"`
	// LegalHolds says what became of the current revision's legal holds
	// (v4): placed (each is held on the restored file) or refused (why).
	LegalHolds string `json:"legal_holds,omitempty"`
}

// estateAttributes is what the restore did with a v2 file's recorded mode
// and owner, after its last revision was in place. Outcome is applied (set
// now), unchanged (already so: the file was made with them, or an earlier
// run set them) or refused (why). Owner says whether the recorded owner
// came back: restored (the destination account the --accounts report
// names owns the file now), kept (the change was refused, so the account
// that ran the restore keeps the file), not_mapped (the report names no
// destination account for it, so the restoring account keeps it) or
// not_requested (no --accounts report was given). Mode and owner_id are
// what the destination entry has afterwards.
type estateAttributes struct {
	Outcome     string `json:"outcome"`
	Owner       string `json:"owner"`
	Mode        string `json:"mode,omitempty"`
	OwnerID     string `json:"owner_id,omitempty"`
	SourceOwner string `json:"source_owner_id,omitempty"`
	// Group says what became of the entry's account group: restored (the
	// group the --accounts report restored for it is named), kept (that
	// change was refused), none (the source named no group, nor does the
	// entry), not_mapped (the source group was not restored) or unknown (a
	// v2 sheet does not say). In the last two cases the entry names no
	// group and its group bits are narrowed to its other bits, so the
	// accounts that were not members get nothing more than before.
	Group       string `json:"group"`
	GroupID     string `json:"group_id,omitempty"`
	SourceGroup string `json:"source_group_id,omitempty"`
}

// narrowGroupBits gives a mode's group bits the value of its other bits.
// Without its account group an entry's group bits would apply to every
// other account, so this keeps them to what non-members had.
func narrowGroupBits(mode uint32) uint32 {
	return mode&^0o070 | (mode&0o007)<<3
}

// readEstateAccounts reads the report estate-restore wrote and returns,
// for each account and each account group it restored, the destination's
// by source ID: the forwarding list that says who owns each old owner's
// files now, and which group each old group became.
func readEstateAccounts(name string) (map[string]string, map[string]string, error) {
	const limit = 16 << 20
	f, err := os.Open(name)
	if err != nil {
		return nil, nil, errors.New("cannot open the --accounts report")
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() > limit {
		return nil, nil, errors.New("--accounts must name the report estate-restore wrote (a regular file of at most 16 MiB)")
	}
	var report estateRestoreReport
	decoder := json.NewDecoder(io.LimitReader(f, limit))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&report) != nil || report.Profile != estateRestoreProfile {
		return nil, nil, errors.New("--accounts must name the report estate-restore wrote")
	}
	owners, groups := map[string]string{}, map[string]string{}
	for _, m := range report.Members {
		if m.Outcome != "restored" && m.Outcome != "replayed" {
			continue
		}
		if m.Kind == "account_group" {
			var source custody.AccountGroupExportReference
			if json.Unmarshal(m.Source, &source) != nil || !store.ValidID(source.ID) || !store.ValidID(m.GroupID) {
				return nil, nil, errors.New("the --accounts report names a restored group without its source and destination IDs")
			}
			groups[source.ID] = m.GroupID
			continue
		}
		if m.Kind != "account" {
			continue
		}
		var source custody.AccountExportReference
		if json.Unmarshal(m.Source, &source) != nil || !store.ValidID(source.ID) || !store.ValidID(m.AccountID) {
			return nil, nil, errors.New("the --accounts report names a restored account without its source and destination IDs")
		}
		if prior, seen := owners[source.ID]; seen && prior != m.AccountID {
			return nil, nil, errors.New("the --accounts report gives one source account two destination accounts")
		}
		owners[source.ID] = m.AccountID
	}
	return owners, groups, nil
}

// estateRevisionOutcome is what the restore did with one earlier revision.
type estateRevisionOutcome struct {
	SourceRevisionID string `json:"source_revision_id"`
	RevisionID       string `json:"revision_id,omitempty"`
	Outcome          string `json:"outcome"`
	LegalHolds       string `json:"legal_holds,omitempty"`
}

// runEstateFilesRestore puts every file of an estate-files export at the
// same path (or below --destination-root) through ordinary intake. Each
// file's command key comes from the sheet's SHA-256 and its path, so a run
// cut short is finished by running again, and repeated files are replayed.
func runEstateFilesRestore(args []string, output, stderr io.Writer) error {
	f, sel := estateFilesFlags("estate-files-restore")
	in := f.String("input-dir", "", "the directory estate-files-export wrote")
	progress := f.Bool("progress", false, "report on standard error, at most every two seconds and when done, how many files are restored")
	accounts := f.String("accounts", "", "the report estate-restore wrote: each file a restored account owned at the source is given to that account's destination account (needs admin)")
	destination := f.String("destination-root", "/", "the folder to restore the export's folder into")
	// The same destination bounds, and defaults, as bundle-restore.
	maxFile := f.Int64("max-file-bytes", 64<<20, "destination file budget")
	maxStored := f.Int64("max-stored-bytes", 1<<30, "destination custody quota")
	storedObjects(f)
	maxEntries := f.Int("namespace-max-entries", store.DefaultNamespaceEntries, "destination namespace quota")
	const usage = "freightctl estate-files-restore --tenant <uuid> --partner <uuid> --input-dir <export dir> [--destination-root /] [--accounts <estate-restore report>] [--max-file-bytes N] [--max-stored-bytes N] [--namespace-max-entries N] [--token-file <token>] [--dsn-file <dsn>] [--storage <custody root>]"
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
	if decoder.Decode(&sheet) != nil || !(sheet.SchemaVersion == 1 && sheet.Profile == estateFilesProfile || sheet.SchemaVersion == 2 && sheet.Profile == estateFilesHistory ||
		sheet.SchemaVersion == 3 && sheet.Profile == estateFilesGroups || sheet.SchemaVersion == 4 && sheet.Profile == estateFilesHolds) ||
		len(sheet.Files) == 0 || len(sheet.Files) > maxEstateFiles {
		return portability.ErrBundle
	}
	// A v4 sheet says whether it read legal holds; only then may it list
	// any, each an opaque case reference, sorted and once.
	if (sheet.SchemaVersion == 4) != (sheet.LegalHolds == "included" || sheet.LegalHolds == "not_read") {
		return portability.ErrBundle
	}
	holdsListed := func(refs []string) bool {
		if len(refs) > 0 && sheet.LegalHolds != "included" || len(refs) > maxEstateFileHolds {
			return false
		}
		for i, r := range refs {
			if !store.ValidCaseReference(r) || i > 0 && refs[i-1] >= r {
				return false
			}
		}
		return true
	}
	if sheet.SchemaVersion == 1 && len(sheet.Folders) > 0 || len(sheet.Folders) > maxEstateFiles {
		return portability.ErrBundle
	}
	for _, folder := range sheet.Folders {
		canonical, err := vpath.Canonical(folder.Path)
		if _, below := cutPathPrefix(folder.Path, sheet.Root); err != nil || canonical != folder.Path || !below || folder.Path == sheet.Root || folder.Mode > 0o777 || !store.ValidID(folder.Owner) ||
			folder.Group != "" && (sheet.SchemaVersion < 3 || !store.ValidID(folder.Group)) {
			return portability.ErrBundle
		}
	}
	for _, file := range sheet.Files {
		// A v1 sheet carries no history; a v2 sheet's history is complete.
		if sheet.SchemaVersion == 1 && (len(file.History) > 0 || file.Owner != "" || file.Mode != nil || file.PublishedAt != nil || file.PublishedBy != "" || file.HistoryTruncated) ||
			file.Group != "" && (sheet.SchemaVersion < 3 || !store.ValidID(file.Group)) || !holdsListed(file.LegalHolds) {
			return portability.ErrBundle
		}
		for _, r := range file.History {
			if !store.ValidID(r.RevisionID) || len(r.SHA256) != 64 || r.Bytes < 0 || r.BytesDeleted != (r.Bundle == "") || !holdsListed(r.LegalHolds) ||
				r.BytesDeleted && len(r.LegalHolds) > 0 {
				return portability.ErrBundle
			}
		}
	}
	var owners, groups map[string]string
	if *accounts != "" {
		if sheet.SchemaVersion < 2 {
			return errors.New("this export records no owners: export again with --history (freightctl-estate-files-v4) to bring owners back")
		}
		if owners, groups, err = readEstateAccounts(*accounts); err != nil {
			return err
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
	// attributes gives a v2 file the mode its sheet recorded and, when the
	// --accounts report names the destination account for its source
	// owner, that owner, once its last revision is in place. Like a mover
	// putting each box's label back: the contents come first, then whose
	// room it goes in. A path that now holds another revision is left as
	// it is, and nothing changes if the entry already matches.
	// revisionID names the file revision the path must still hold; a folder
	// passes "" and must still be a folder.
	attributes := func(sourceOwner, sourceGroup string, recordedMode *uint32, destinationPath, revisionID string) *estateAttributes {
		result := &estateAttributes{Owner: "not_requested", SourceOwner: sourceOwner, SourceGroup: sourceGroup}
		want, mapped := owners[sourceOwner]
		if owners != nil {
			// Until the mapped owner is in place, the restorer keeps it.
			result.Owner = map[bool]string{true: "kept", false: "not_mapped"}[mapped]
		}
		// The group the entry should name: the one the report restored for
		// its source group, or none. An unmapped or unknown group is never
		// guessed: the entry names none and its group bits are narrowed.
		wantGroup, groupMapped := groups[sourceGroup]
		narrow := false
		switch {
		case sheet.SchemaVersion < 3:
			result.Group, narrow = "unknown", true
		case sourceGroup == "":
			result.Group = "none"
		case groupMapped:
			result.Group = "kept"
		default:
			result.Group, narrow = "not_mapped", true
		}
		if !groupMapped {
			wantGroup = ""
		}
		if recordedMode != nil && narrow {
			narrowed := narrowGroupBits(*recordedMode)
			recordedMode = &narrowed
		}
		entry, err := service.StatPath(ctx, scope, destinationPath)
		if err != nil {
			result.Outcome = "refused: " + err.Error()
			return result
		}
		if revisionID != "" && entry.FileID != revisionID {
			result.Outcome = "refused: the path now holds another revision"
			return result
		}
		if revisionID == "" && entry.Kind != "dir" {
			result.Outcome = "refused: the path is no longer a folder"
			return result
		}
		command := store.PathCommand{Operation: "setstat", Path: destinationPath, ExpectedRevision: &entry.Revision}
		if recordedMode != nil && *recordedMode != entry.Mode {
			mode := *recordedMode
			command.Mode = &mode
		}
		if mapped && want != entry.Owner {
			command.Owner = &want
		}
		if wantGroup != entry.Group {
			command.Group = &wantGroup
		}
		result.Outcome = "unchanged"
		if command.Mode != nil || command.Owner != nil || command.Group != nil {
			// The key names the exact change from the exact entry revision,
			// so an answer lost in transit is replayed, never repeated.
			change, _ := json.Marshal(command)
			key := "estate-files-attrs:" + sheetSHA[:16] + ":" + secure.Digest(append([]byte(revisionID+"\n"), change...))[:32]
			changed, err := service.PathCommand(ctx, scope, key, command)
			if err != nil {
				result.Outcome = "refused: " + err.Error()
				return result
			}
			entry, result.Outcome = &changed.Entry, "applied"
		}
		if mapped && entry.Owner == want {
			result.Owner = "restored"
		}
		if groupMapped && entry.Group == wantGroup {
			result.Group = "restored"
		}
		result.Mode, result.OwnerID, result.GroupID = fmt.Sprintf("%04o", entry.Mode), entry.Owner, entry.Group
		return result
	}
	var outcomes []estateFilesOutcome
	refused, kept, holdsRefused := 0, 0, 0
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
			if sheet.SchemaVersion >= 2 {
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
		// place holds a restored revision under each legal hold its source
		// revision had, by the ordinary hold command (root admin and
		// audit_read). The key names the restored file and the case, so a
		// rerun (which restores the same file again) replays it, and a
		// source revision two paths shared, which becomes two destination
		// files, is held twice: once on each copy of the bytes. A hold that
		// cannot be placed fails the run.
		place := func(restored string, refs []string) string {
			for _, ref := range refs {
				key := "estate-files:" + sheetSHA[:16] + ":hold:" + secure.Digest([]byte(restored + "\n" + ref))[:32]
				if _, err := db.PlaceLegalHold(ctx, scope, key, restored, ref); err != nil {
					counts["legal_holds_refused"]++
					holdsRefused++
					return "refused: " + err.Error()
				}
				counts["legal_holds_placed"]++
			}
			if len(refs) == 0 {
				return ""
			}
			return "placed"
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
			result.LegalHolds = place(restored.ID, earlier.LegalHolds)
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
				outcome.LegalHolds = place(restored.ID, file.LegalHolds)
			}
		}
		if outcome.Outcome != "restored" && outcome.Outcome != "replayed" {
			refused++
			counts["refused"]++
		} else {
			counts[outcome.Outcome]++
			if sheet.SchemaVersion >= 2 {
				outcome.Attributes = attributes(file.Owner, file.Group, file.Mode, destinationPath, outcome.RevisionID)
				switch a := outcome.Attributes; {
				case a.Outcome == "applied" || a.Outcome == "unchanged":
					counts["attributes_"+a.Outcome]++
				default:
					kept++
					counts["attributes_refused"]++
				}
				if outcome.Attributes.Owner == "not_mapped" {
					counts["owners_not_mapped"]++
				}
			}
		}
		outcomes = append(outcomes, outcome)
	}
	report(len(sheet.Files))
	// Then the folders, deepest first, so a folder's own mode or owner is
	// set only after everything inside it: like a mover who locks each
	// room only once its boxes are in.
	folderOutcomes := []estateFolderOutcome{}
	order := slices.Clone(sheet.Folders)
	sort.SliceStable(order, func(i, j int) bool { return strings.Count(order[i].Path, "/") > strings.Count(order[j].Path, "/") })
	for _, folder := range order {
		relative, _ := cutPathPrefix(folder.Path, sheet.Root)
		outcome := estateFolderOutcome{Path: path.Join(target, relative), Outcome: "restored"}
		if err := ensureFolder(outcome.Path); err != nil {
			outcome.Outcome = "refused: " + err.Error()
			refused++
			counts["folders_refused"]++
			folderOutcomes = append(folderOutcomes, outcome)
			continue
		}
		mode := folder.Mode
		outcome.Attributes = attributes(folder.Owner, folder.Group, &mode, outcome.Path, "")
		counts["folders_restored"]++
		switch a := outcome.Attributes; {
		case a.Outcome == "applied" || a.Outcome == "unchanged":
			counts["attributes_"+a.Outcome]++
		default:
			kept++
			counts["attributes_refused"]++
		}
		if outcome.Attributes.Owner == "not_mapped" {
			counts["owners_not_mapped"]++
		}
		folderOutcomes = append(folderOutcomes, outcome)
	}
	sort.Slice(folderOutcomes, func(i, j int) bool { return folderOutcomes[i].Path < folderOutcomes[j].Path })
	summary := map[string]any{"manifest_sha256": sheetSHA, "counts": counts, "files": outcomes}
	if len(folderOutcomes) > 0 {
		summary["folders"] = folderOutcomes
	}
	// The export could not read legal holds, so none were placed: the
	// report says so rather than letting silence read as "none held".
	if sheet.LegalHolds == "not_read" {
		summary["legal_holds"] = "not_read_at_source"
	}
	if err = json.NewEncoder(output).Encode(summary); err != nil {
		return err
	}
	if refused > 0 {
		return fmt.Errorf("%d of %d files and folders were refused; see the report", refused, len(sheet.Files)+len(sheet.Folders))
	}
	if holdsRefused > 0 {
		return fmt.Errorf("%d restored revisions are missing a legal hold their source had; see the report", holdsRefused)
	}
	if kept > 0 {
		return fmt.Errorf("%d of %d files and folders were restored but kept the restorer's owner or mode; see the report", kept, len(sheet.Files)+len(sheet.Folders))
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

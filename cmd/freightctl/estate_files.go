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
	out := f.String("output-dir", "", "a new, empty, private directory for the bundles and estate-files.json")
	const usage = "freightctl estate-files-export --tenant <uuid> --partner <uuid> --output-dir <new private dir> [--root /] [--token-file <token>] [--dsn-file <dsn>] [--storage <custody root>]"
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

	// Pack them greedily into bundles within the bundle bounds.
	directory, err := os.OpenRoot(*out)
	if err != nil {
		return err
	}
	defer directory.Close()
	sheet := estateFilesSheet{SchemaVersion: 1, Profile: estateFilesProfile, SourceTenant: scope.Tenant, SourcePartner: scope.Partner, Root: start}
	for first := 0; first < len(files); {
		last, payload := first, int64(0)
		for last < len(files) && last-first < portability.MaxFiles && payload+files[last].Bytes <= portability.MaxPayloadBytes {
			payload += files[last].Bytes
			last++
		}
		name := fmt.Sprintf("files-%04d.tar", len(sheet.Bundles)+1)
		ids := make([]string, 0, last-first)
		for _, file := range files[first:last] {
			ids = append(ids, file.RevisionID)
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
		for i := first; i < last; i++ {
			m, ok := digests[files[i].RevisionID]
			if !ok || m.Size != files[i].Bytes {
				return errors.New("a bundle does not hold the revision the folder listed")
			}
			files[i].SHA256, files[i].Bundle = m.SHA256, name
		}
		sheet.Bundles = append(sheet.Bundles, estateFileBundle{Name: name, SHA256: report.ArchiveSHA256, Files: last - first, Bytes: report.PayloadBytes})
		first = last
		if *progress {
			var packed int64
			for _, b := range sheet.Bundles {
				packed += b.Bytes
			}
			fmt.Fprintf(stderr, "estate-files-export: %d of %d files packed in %d bundles, %d bytes\n", last, len(files), len(sheet.Bundles), packed)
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
	Path       string `json:"path"`
	Outcome    string `json:"outcome"`
	RevisionID string `json:"revision_id,omitempty"`
	Acceptance string `json:"acceptance,omitempty"`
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
	if decoder.Decode(&sheet) != nil || sheet.SchemaVersion != 1 || sheet.Profile != estateFilesProfile || len(sheet.Files) == 0 || len(sheet.Files) > maxEstateFiles {
		return portability.ErrBundle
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
		bundle, known := bundles[file.Bundle]
		if !ok || !known || !store.ValidID(file.RevisionID) || len(file.SHA256) != 64 {
			return portability.ErrBundle
		}
		destinationPath := path.Join(target, relative)
		outcome := estateFilesOutcome{Path: destinationPath}
		// The verified member reads from the bundle, so the bundle stays open
		// until this file is restored.
		func() {
			archive, err := directory.Open(bundle.Name)
			if err != nil {
				outcome.Outcome = "refused: the bundle is missing"
				return
			}
			defer archive.Close()
			info, err := archive.Stat()
			if err != nil {
				outcome.Outcome = "refused: the bundle is unreadable"
				return
			}
			member, err := portability.VerifySelectedFile(archive, info.Size(), bundle.SHA256, file.RevisionID)
			if err != nil {
				outcome.Outcome = "refused: the bundle does not match its recorded SHA-256"
				return
			}
			if src := member.Source(); src.Revision.Size != file.Bytes || src.Revision.SHA256 != file.SHA256 || src.Tenant != sheet.SourceTenant || src.Partner != sheet.SourcePartner {
				outcome.Outcome = "refused: the bundle's file is not the one the inventory lists"
				return
			}
			if err = ensureFolder(path.Dir(destinationPath)); err != nil {
				outcome.Outcome = "refused: " + err.Error()
				return
			}
			key := "estate-files:" + sheetSHA[:16] + ":" + secure.Digest([]byte(destinationPath))[:32]
			restored, replayed, err := service.RestorePortableFile(ctx, scope, key, destinationPath, member)
			if err != nil {
				outcome.Outcome = "refused: " + err.Error()
				return
			}
			outcome.Outcome, outcome.RevisionID, outcome.Acceptance = "restored", restored.ID, custody.Acceptance(restored)
			if replayed {
				outcome.Outcome = "replayed"
			}
		}()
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

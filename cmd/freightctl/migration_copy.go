package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/migration"
	"github.com/ctlplne/freightctl/internal/protectedfs"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/ctlplne/freightctl/internal/workflow"
)

// migrationSourceFile names the incumbent account: its SFTP address and
// user, a file holding its pinned host public key, our client key
// reference and fingerprint, and the folder to copy.
type migrationSourceFile struct {
	Schema         int    `json:"schema_version"`
	Address        string `json:"address"`
	User           string `json:"user"`
	HostPublicFile string `json:"host_public_reference"`
	KeyFile        string `json:"key_reference"`
	KeyFingerprint string `json:"key_fingerprint"`
	Root           string `json:"root"`
}

func readMigrationSource(file string) (migration.SFTPSource, error) {
	data, err := secure.ReadSecret(file, 16<<10)
	if err != nil {
		return migration.SFTPSource{}, err
	}
	defer data.Close()
	var f migrationSourceFile
	if workflow.Decode(data.Bytes, &f) != nil || f.Schema != 1 {
		return migration.SFTPSource{}, migration.ErrCopyInput
	}
	host, err := secure.ReadSSHPublic(f.HostPublicFile)
	if err != nil {
		return migration.SFTPSource{}, err
	}
	return migration.SFTPSource{Root: f.Root, Destination: secure.SSHDestination{Address: f.Address, User: f.User, Host: host,
		KeyFile: f.KeyFile, KeyFingerprint: f.KeyFingerprint}}, nil
}

type migrationRun struct {
	ctx     context.Context
	stop    func()
	service *custody.Service
	scope   store.Scope
	close   func()
}

func openMigrationRun(f *flag.FlagSet, args []string, extra func()) (*migrationRun, *string, *string, error) {
	tenant := f.String("tenant", "", "tenant UUID")
	partner := f.String("partner", "", "partner UUID")
	dsn := f.String("dsn-file", ".private/pg-runtime.dsn", "protected runtime database reference")
	token := f.String("token-file", "", "protected 64-character credential with write")
	storage := f.String("storage", ".private/custody", "private custody directory")
	maxFile := f.Int64("max-file-bytes", 64<<20, "largest file copied; larger files are listed as refused")
	sourceFile := f.String("source-file", "", "protected JSON naming the incumbent SFTP account")
	out := f.String("out", "", "new file for the JSON result (written owner-only, never replaced)")
	extra()
	if err := f.Parse(args); err != nil {
		return nil, nil, nil, err
	}
	if f.NArg() != 0 || *token == "" || *sourceFile == "" || *out == "" || *maxFile < 1 || *maxFile > 1<<30 {
		return nil, nil, nil, errors.New("needs --tenant, --partner, --token-file, --source-file, --out and a file limit of 1 byte to 1 GiB")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	db, err := store.Open(ctx, *dsn)
	if err != nil {
		stop()
		return nil, nil, nil, err
	}
	disk, err := custody.Open(*storage)
	if err != nil {
		db.Pool.Close()
		stop()
		return nil, nil, nil, err
	}
	credential, err := secure.ReadSecret(*token, 64)
	if err != nil {
		disk.Close()
		db.Pool.Close()
		stop()
		return nil, nil, nil, err
	}
	scope := store.Scope{Tenant: *tenant, Partner: *partner, TokenHash: secure.Digest(credential.Bytes)}
	credential.Close()
	return &migrationRun{ctx: ctx, stop: stop, scope: scope, service: &custody.Service{DB: db, Disk: disk, MaxFile: *maxFile, MaxStored: 1 << 40},
		close: func() { disk.Close(); db.Pool.Close(); stop() }}, sourceFile, out, nil
}

// writeResult writes one JSON result to a new owner-only file and returns
// the exact bytes written (a wave record binds their digest).
func writeResult(path string, value any) ([]byte, error) {
	raw, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return nil, err
	}
	raw = append(raw, '\n')
	return raw, writeRaw(path, raw)
}

func writeRaw(path string, raw []byte) error {
	f, err := protectedfs.CreateExclusive(path)
	if err != nil {
		return err
	}
	_, err = f.Write(raw)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

// migration-copy-sftp copies one incumbent account's folder, read-only,
// into a target folder and writes the wave's manifest.
func runMigrationCopy(args []string, stdout, stderr io.Writer) error {
	f := flag.NewFlagSet("migration-copy-sftp", flag.ContinueOnError)
	f.SetOutput(stderr)
	var wave, target *string
	var maxFiles *int
	var maxBytes *int64
	var progress *bool
	run, sourceFile, out, err := openMigrationRun(f, args, func() {
		progress = f.Bool("progress", false, "report on standard error, at most every two seconds and when done, how many source entries are done and how many bytes are copied")
		wave = f.String("wave", "", "wave UUID; run again with the same wave to resume")
		target = f.String("target", "", "virtual folder the source root maps to")
		maxFiles = f.Int("max-files", 10000, "most source entries in this wave, 1 to 100000")
		maxBytes = f.Int64("max-bytes", 10<<30, "most bytes newly copied in this wave")
	})
	if err != nil {
		return err
	}
	defer run.close()
	src, err := readMigrationSource(*sourceFile)
	if err != nil {
		return err
	}
	options := migration.CopyOptions{Wave: *wave, Target: *target, MaxFiles: *maxFiles, MaxBytes: *maxBytes}
	if *progress {
		var last time.Time
		options.Progress = func(done, total int, bytes int64) {
			if done < total && time.Since(last) < 2*time.Second {
				return
			}
			last = time.Now()
			fmt.Fprintf(stderr, "migration-copy-sftp: %d of %d entries, %d bytes copied\n", done, total, bytes)
		}
	}
	m, err := migration.Copy(run.ctx, run.service, run.scope, src, options)
	if m == nil {
		return err
	}
	raw, werr := writeResult(*out, m)
	if werr != nil {
		return werr
	}
	summary := map[string]any{"wave_id": m.Wave, "copied": m.Copied, "already_copied": m.Already, "refused": m.Refused, "bytes_copied": m.Bytes, "manifest": *out}
	if err == nil {
		// A finished copy is recorded once; later runs of the same wave
		// keep the first record and its manifest.
		w, rerr := migration.RecordWave(run.ctx, run.service.DB, run.scope, m, raw)
		if rerr != nil {
			return rerr
		}
		summary["recorded_manifest_sha256"], summary["state"] = w.ManifestSHA256, w.State
	}
	json.NewEncoder(stdout).Encode(summary)
	return err
}

// migration-compare-sftp re-reads the source and the target and writes
// what is identical and what differs since a wave's manifest.
func runMigrationCompare(args []string, stdout, stderr io.Writer) error {
	f := flag.NewFlagSet("migration-compare-sftp", flag.ContinueOnError)
	f.SetOutput(stderr)
	var manifestFile *string
	run, sourceFile, out, err := openMigrationRun(f, args, func() {
		manifestFile = f.String("manifest", "", "the wave's manifest written by migration-copy-sftp")
	})
	if err != nil {
		return err
	}
	defer run.close()
	src, err := readMigrationSource(*sourceFile)
	if err != nil {
		return err
	}
	m, raw, err := readManifest(*manifestFile)
	if err != nil {
		return err
	}
	c, err := migration.Compare(run.ctx, run.service, run.scope, src, m)
	if err != nil {
		return err
	}
	report, err := writeResult(*out, c)
	if err != nil {
		return err
	}
	// The comparison is filed with the wave, so the browser and HTTPS show
	// what was compared; the report file stays the operator's full copy.
	recorded, _, err := migration.RecordComparison(run.ctx, run.service.DB, run.scope, "check", raw, c, report)
	if err != nil {
		return fmt.Errorf("the comparison was written to %s but not recorded with the wave: %w", *out, err)
	}
	return json.NewEncoder(stdout).Encode(map[string]any{"wave_id": c.Wave, "comparison_id": recorded.ID, "identical": c.Identical, "differences": len(c.Differences), "report": *out})
}

func readManifest(file string) (*migration.Manifest, []byte, error) {
	raw, err := secure.ReadSecret(file, 64<<20)
	if err != nil {
		return nil, nil, err
	}
	defer raw.Close()
	var m migration.Manifest
	if err = json.Unmarshal(raw.Bytes, &m); err != nil {
		return nil, nil, migration.ErrCopyInput
	}
	return &m, append([]byte(nil), raw.Bytes...), nil
}

// migration-cutover-sftp compares once more and puts the wave in effect
// only when the incumbent and the copy are identical.
func runMigrationCutover(args []string, stdout, stderr io.Writer) error {
	f := flag.NewFlagSet("migration-cutover-sftp", flag.ContinueOnError)
	f.SetOutput(stderr)
	var manifestFile *string
	run, sourceFile, out, err := openMigrationRun(f, args, func() {
		manifestFile = f.String("manifest", "", "the manifest recorded for the wave by migration-copy-sftp")
	})
	if err != nil {
		return err
	}
	defer run.close()
	src, err := readMigrationSource(*sourceFile)
	if err != nil {
		return err
	}
	m, raw, err := readManifest(*manifestFile)
	if err != nil {
		return err
	}
	c, report, w, err := migration.CutOver(run.ctx, run.service, run.scope, src, m, raw)
	if report != nil {
		if werr := writeRaw(*out, report); werr != nil {
			return werr
		}
	}
	if err != nil {
		if c != nil {
			json.NewEncoder(stdout).Encode(map[string]any{"wave_id": m.Wave, "state": "copied", "differences": len(c.Differences), "report": *out})
		}
		return err
	}
	return json.NewEncoder(stdout).Encode(map[string]any{"wave_id": w.ID, "state": w.State, "comparison_sha256": w.ComparisonSHA256, "cut_over_at": w.CutOverAt, "report": *out})
}

// migration-rollback-sftp carries files added since the copy back to the
// incumbent and, with no conflicts, records the wave as rolled back.
func runMigrationRollback(args []string, stdout, stderr io.Writer) error {
	f := flag.NewFlagSet("migration-rollback-sftp", flag.ContinueOnError)
	f.SetOutput(stderr)
	var manifestFile *string
	var carryDeletions *bool
	run, sourceFile, out, err := openMigrationRun(f, args, func() {
		manifestFile = f.String("manifest", "", "the manifest recorded for the wave by migration-copy-sftp")
		carryDeletions = f.Bool("carry-deletions", false, "also remove from the incumbent each copied file deleted in freightctl since, while the incumbent still holds exactly the copied bytes")
	})
	if err != nil {
		return err
	}
	defer run.close()
	src, err := readMigrationSource(*sourceFile)
	if err != nil {
		return err
	}
	m, raw, err := readManifest(*manifestFile)
	if err != nil {
		return err
	}
	r, report, w, err := migration.RollBack(run.ctx, run.service, run.scope, src, m, raw, migration.RollbackOptions{CarryDeletions: *carryDeletions})
	if report != nil {
		if werr := writeRaw(*out, report); werr != nil {
			return werr
		}
	}
	if err != nil {
		if r != nil {
			json.NewEncoder(stdout).Encode(map[string]any{"wave_id": m.Wave, "state": "cut_over", "returned": r.Returned, "deleted_at_source": r.Deleted, "conflicts": r.Conflicts, "report": *out})
		}
		return err
	}
	return json.NewEncoder(stdout).Encode(map[string]any{"wave_id": w.ID, "state": w.State, "returned": r.Returned, "deleted_at_source": r.Deleted, "rolled_back_at": w.RolledBackAt, "report": *out})
}

// migration-import-sftpgo-accounts gives selected SFTPGo users freightctl
// accounts rooted at their copied folders, with mapped permissions, new
// tokens and their SSH keys, and writes what was and was not imported.
func runMigrationImportAccounts(args []string, stdout, stderr io.Writer) error {
	f := flag.NewFlagSet("migration-import-sftpgo-accounts", flag.ContinueOnError)
	f.SetOutput(stderr)
	tenant := f.String("tenant", "", "tenant UUID")
	partner := f.String("partner", "", "partner UUID")
	dsn := f.String("dsn-file", ".private/pg-runtime.dsn", "protected runtime database reference")
	admin := f.String("admin-dsn-file", ".private/pg-admin.dsn", "protected administrator database reference (SSH key enrollment)")
	token := f.String("token-file", "", "protected credential of an account manager with write")
	storage := f.String("storage", ".private/custody", "private custody directory")
	dumpFile := f.String("source-file", "", "protected SFTPGo format-17 dump")
	users := f.String("users", "", "comma-separated SFTPGo usernames to import")
	targetRoot := f.String("target-root", "", "folder under which each user's folder is <target-root>/<username>")
	tokenDir := f.String("token-dir", "", "private folder for the imported accounts' new tokens")
	out := f.String("out", "", "new file for the JSON result")
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() != 0 || *token == "" || *dumpFile == "" || *users == "" || *targetRoot == "" || *tokenDir == "" || *out == "" {
		return migration.ErrImportInput
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	db, err := store.Open(ctx, *dsn)
	if err != nil {
		return err
	}
	defer db.Pool.Close()
	disk, err := custody.Open(*storage)
	if err != nil {
		return err
	}
	defer disk.Close()
	credential, err := secure.ReadSecret(*token, 64)
	if err != nil {
		return err
	}
	scope := store.Scope{Tenant: *tenant, Partner: *partner, TokenHash: secure.Digest(credential.Bytes)}
	credential.Close()
	dump, err := secure.ReadSecret(*dumpFile, 8<<20)
	if err != nil {
		return err
	}
	defer dump.Close()
	result, err := migration.ImportSFTPGoAccounts(ctx, &custody.Service{DB: db, Disk: disk, MaxFile: 1, MaxStored: 1}, scope, dump.Bytes,
		migration.ImportOptions{Users: strings.Split(*users, ","), TargetRoot: *targetRoot, TokenDir: *tokenDir, AdminRef: *admin})
	if result != nil {
		if _, werr := writeResult(*out, result); werr != nil {
			return werr
		}
		summary := map[string]string{}
		for _, a := range result.Accounts {
			summary[a.SourceUser] = a.Outcome
		}
		json.NewEncoder(stdout).Encode(map[string]any{"accounts": summary, "report": *out})
	}
	return err
}

// migration-translate-sftpgo-rules turns SFTPGo upload rules with HTTP POST
// hooks into notification subscription drafts for the imported accounts.
// It reads only the dump and writes a new private file; nothing is created
// until an operator completes a draft and runs notification-subscribe.
func runMigrationTranslateRules(args []string, stdout, stderr io.Writer) error {
	f := flag.NewFlagSet("migration-translate-sftpgo-rules", flag.ContinueOnError)
	f.SetOutput(stderr)
	dumpFile := f.String("source-file", "", "protected SFTPGo format-17 dump")
	users := f.String("users", "", "comma-separated imported SFTPGo usernames")
	targetRoot := f.String("target-root", "", "the account import's --target-root")
	out := f.String("out", "", "new file for the JSON drafts")
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() != 0 || *dumpFile == "" || *users == "" || *targetRoot == "" || *out == "" {
		return migration.ErrImportInput
	}
	dump, err := secure.ReadSecret(*dumpFile, 8<<20)
	if err != nil {
		return err
	}
	defer dump.Close()
	drafts, err := migration.TranslateSFTPGoNotifications(dump.Bytes, strings.Split(*users, ","), *targetRoot)
	if err != nil {
		return err
	}
	if _, err = writeResult(*out, drafts); err != nil {
		return err
	}
	io.WriteString(stdout, strconv.Itoa(len(drafts))+" notification drafts written to "+*out+"\n")
	return nil
}

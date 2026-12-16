package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"os"
	"os/signal"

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
	run, sourceFile, out, err := openMigrationRun(f, args, func() {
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
	m, err := migration.Copy(run.ctx, run.service, run.scope, src, migration.CopyOptions{Wave: *wave, Target: *target, MaxFiles: *maxFiles, MaxBytes: *maxBytes})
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
	m, _, err := readManifest(*manifestFile)
	if err != nil {
		return err
	}
	c, err := migration.Compare(run.ctx, run.service, run.scope, src, m)
	if err != nil {
		return err
	}
	if _, err = writeResult(*out, c); err != nil {
		return err
	}
	return json.NewEncoder(stdout).Encode(map[string]any{"wave_id": c.Wave, "identical": c.Identical, "differences": len(c.Differences), "report": *out})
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
	r, report, w, err := migration.RollBack(run.ctx, run.service, run.scope, src, m, raw)
	if report != nil {
		if werr := writeRaw(*out, report); werr != nil {
			return werr
		}
	}
	if err != nil {
		if r != nil {
			json.NewEncoder(stdout).Encode(map[string]any{"wave_id": m.Wave, "state": "cut_over", "returned": r.Returned, "conflicts": r.Conflicts, "report": *out})
		}
		return err
	}
	return json.NewEncoder(stdout).Encode(map[string]any{"wave_id": w.ID, "state": w.State, "returned": r.Returned, "rolled_back_at": w.RolledBackAt, "report": *out})
}

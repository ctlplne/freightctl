package main

import (
	"archive/zip"
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"
	"unicode/utf8"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/protectedfs"
	"github.com/ctlplne/freightctl/internal/redact"
	"github.com/ctlplne/freightctl/internal/store"
)

// A support bundle (docs/support-bundle.md) is the envelope an operator
// sends to whoever helps them diagnose a problem. It holds facts about this
// installation (build, database and schema, custody disk space, clocks) and
// the ends of the log files the operator names, each line passed through
// internal/redact first, so secrets and email addresses stay home while the
// story of what happened travels. It reads no tenant data. The bundle is a
// new owner-only zip whose manifest lists each entry's SHA-256, so the
// receiver can tell nothing was changed on the way.

const (
	supportMaxLogs     = 16
	supportMaxLineSize = 1 << 20
)

type supportLogFlags []string

func (f *supportLogFlags) String() string { return "" }
func (f *supportLogFlags) Set(v string) error {
	if v == "" || len(*f) >= supportMaxLogs {
		return fmt.Errorf("-log-file names one log file, at most %d times", supportMaxLogs)
	}
	*f = append(*f, v)
	return nil
}

type supportEntry struct {
	Name   string `json:"name"`
	Bytes  int64  `json:"bytes"`
	SHA256 string `json:"sha256"`
}

type supportLog struct {
	Entry       string        `json:"entry"`
	Source      string        `json:"source_name"`
	SourceBytes int64         `json:"source_bytes"`
	FromOffset  int64         `json:"from_offset"`
	Truncated   bool          `json:"truncated"`
	Lines       int           `json:"lines"`
	Dropped     int           `json:"lines_dropped"`
	LongLines   int           `json:"lines_shortened"`
	Redactions  redact.Counts `json:"redactions"`
}

type supportManifest struct {
	Schema int `json:"schema"`
	// Format names these bytes as a support bundle manifest, so a signed
	// one can never pass for a signed audit snapshot.
	Format     string         `json:"format"`
	CreatedAt  time.Time      `json:"created_at"`
	Entries    []supportEntry `json:"entries"`
	Logs       []supportLog   `json:"logs"`
	Redactions redact.Counts  `json:"redactions"`
}

type supportCustody struct {
	FreeBytes int64  `json:"free_bytes"`
	SizeBytes int64  `json:"size_bytes"`
	Error     string `json:"error,omitempty"`
}

type supportSystem struct {
	CollectedAt time.Time `json:"collected_at"`
	Freightctl  struct {
		Version string `json:"version"`
		Go      string `json:"go"`
		OS      string `json:"os"`
		Arch    string `json:"arch"`
		Schema  int    `json:"schema_version"`
	} `json:"freightctl"`
	Database *store.Diagnosis `json:"database"`
	Custody  *supportCustody  `json:"custody"`
	// Metrics says whether the /metrics snapshot was taken: its host, size
	// and SHA-256 (the entry metrics.txt), or why not.
	Metrics *supportMetrics `json:"metrics,omitempty"`
}

type supportMetrics struct {
	Host   string `json:"host"`
	Bytes  int    `json:"bytes,omitempty"`
	SHA256 string `json:"sha256,omitempty"`
	Error  string `json:"error,omitempty"`
}

var supportName = regexp.MustCompile(`[^A-Za-z0-9._-]`)

const supportReadme = `freightctl support bundle

What is inside
  system.json    this installation: build, Go and platform, the database's
                 reachability, the first startup check that fails (if any),
                 applied and expected schema versions, server version and
                 clock difference, and the custody disk's free space.
  logs/          the end of each log file the operator named, line by line.
  manifest.json  every other entry's size and SHA-256, and what was redacted.
  metrics.txt    (when asked for) serve's /metrics at the time: counts and
                 gauges, which never carry names, paths or secrets.
  manifest.sig   (signed bundles) the Ed25519 signature of manifest.json's
                 exact bytes, and signer-public.pem the key that made it.
                 Check it against a key you already trust, never against
                 signer-public.pem alone: freightctl support-bundle-verify,
                 or openssl pkeyutl -verify -pubin -inkey <trusted key>
                 -rawin -in manifest.json -sigfile manifest.sig.

What was taken out
  Before a log line was written here it was redacted: values whose key names
  a secret (password, token, secret, cookie, authorization, credential,
  passcode, claim, private key, API or access key, DSN), Authorization and
  Cookie headers, bearer tokens, passwords inside URLs, JSON Web Tokens, the
  secret half of freightctl links, private key blocks and email addresses.
  Digests and identifiers stay, so records can still be matched. A secret
  written with no telling key or shape cannot be recognized: read the logs
  before sending them if they come from other programs.

Nothing here is tenant data. The bundle was written once, owner-only.
`

func runSupportBundle(args []string, stdout, stderr io.Writer) error {
	f := flag.NewFlagSet("support-bundle", flag.ContinueOnError)
	f.SetOutput(stderr)
	output := f.String("output", "", "new file for the bundle (a zip); never overwritten")
	var logs supportLogFlags
	f.Var(&logs, "log-file", "a log file to include after redaction; repeat for each, at most 16")
	maxLog := f.Int64("max-log-bytes", 16<<20, "most bytes read from the end of each log file, 1 KiB to 256 MiB")
	dsn := f.String("dsn-file", ".private/pg-runtime.dsn", "protected runtime database reference to describe; empty skips the database")
	storage := f.String("storage", "", "custody directory whose free space to record; empty skips it")
	signingKey := f.String("signing-key-file", "", "protected Ed25519 identity (PKCS8 PEM) that signs the manifest; empty leaves the bundle unsigned")
	metricsURL := f.String("metrics-url", "", "https URL of serve's /metrics to snapshot into metrics.txt; empty skips it")
	metricsToken := f.String("metrics-token-file", "", "protected bearer token reference for -metrics-url (serve's -metrics-token-file)")
	metricsCA := f.String("metrics-ca-file", "", "PEM certificate(s) to trust for -metrics-url besides the system roots")
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() != 0 || *output == "" || *maxLog < 1<<10 || *maxLog > 256<<20 {
		return errors.New("support-bundle needs -output and a -max-log-bytes from 1 KiB to 256 MiB")
	}
	if _, err := os.Lstat(*output); !errors.Is(err, fs.ErrNotExist) {
		return errors.New("support bundle output must be a new file")
	}
	if *metricsURL != "" && (!strings.HasPrefix(*metricsURL, "https://") || *metricsToken == "") {
		return errors.New("support-bundle -metrics-url must be https and needs -metrics-token-file")
	}
	created := time.Now().UTC().Truncate(time.Second)
	system := supportSystem{CollectedAt: created}
	system.Freightctl.Version, system.Freightctl.Go, system.Freightctl.OS, system.Freightctl.Arch = agentBuildVersion(), runtime.Version(), runtime.GOOS, runtime.GOARCH
	system.Freightctl.Schema = store.SchemaVersion()
	if *dsn != "" {
		d := store.Diagnose(context.Background(), *dsn)
		system.Database = &d
	}
	// The metrics snapshot is taken now, with the other facts; a failure is
	// recorded rather than fatal, since bundles are made when things break.
	var metricsText []byte
	if *metricsURL != "" {
		metricsText, system.Metrics = snapshotMetrics(*metricsURL, *metricsToken, *metricsCA)
	}
	if *storage != "" {
		c := &supportCustody{}
		if disk, err := custody.OpenExisting(*storage); err != nil {
			c.Error = err.Error()
		} else {
			c.FreeBytes, c.SizeBytes, err = disk.FilesystemSpace()
			if err != nil {
				c.Error = err.Error()
			}
			disk.Close()
		}
		system.Custody = c
	}

	dir := filepath.Dir(*output)
	tmp, err := protectedfs.CreateExclusive(filepath.Join(dir, ".freightctl-bundle-"+secure.NewID()))
	if err != nil {
		return errors.New("cannot stage the bundle in the output directory")
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	zw := zip.NewWriter(tmp)
	manifest := supportManifest{Schema: 1, Format: secure.SupportBundleFormat, CreatedAt: created, Entries: []supportEntry{}, Logs: []supportLog{}, Redactions: redact.Counts{}}
	add := func(name string, write func(io.Writer) error) error {
		h := &zip.FileHeader{Name: name, Method: zip.Deflate, Modified: created}
		h.SetMode(0o600)
		w, err := zw.CreateHeader(h)
		if err != nil {
			return err
		}
		digest := secure.NewDigest()
		counter := &countingWriter{}
		if err = write(io.MultiWriter(w, digest, counter)); err != nil {
			return err
		}
		manifest.Entries = append(manifest.Entries, supportEntry{Name: name, Bytes: counter.n, SHA256: hex.EncodeToString(digest.Sum(nil))})
		return nil
	}
	if err = add("README.txt", func(w io.Writer) error { _, err := io.WriteString(w, supportReadme); return err }); err != nil {
		return err
	}
	if err = add("system.json", func(w io.Writer) error {
		e := json.NewEncoder(w)
		e.SetIndent("", "  ")
		return e.Encode(system)
	}); err != nil {
		return err
	}
	if metricsText != nil {
		if err = add("metrics.txt", func(w io.Writer) error { _, err := w.Write(metricsText); return err }); err != nil {
			return err
		}
	}
	for i, path := range logs {
		name := supportName.ReplaceAllString(filepath.Base(path), "_")
		if len(name) > 64 {
			name = name[:64]
		}
		entry := fmt.Sprintf("logs/%02d-%s", i+1, name)
		var summary supportLog
		if err = add(entry, func(w io.Writer) error {
			summary, err = copyRedactedLog(path, *maxLog, w)
			return err
		}); err != nil {
			return fmt.Errorf("log file %d: %w", i+1, err)
		}
		summary.Entry, summary.Source = entry, name
		manifest.Logs = append(manifest.Logs, summary)
		manifest.Redactions.Add(summary.Redactions)
	}
	var manifestBytes bytes.Buffer
	e := json.NewEncoder(&manifestBytes)
	e.SetIndent("", "  ")
	if err = e.Encode(manifest); err != nil {
		return err
	}
	raw := func(name string, data []byte) error {
		h := &zip.FileHeader{Name: name, Method: zip.Deflate, Modified: created}
		h.SetMode(0o600)
		w, err := zw.CreateHeader(h)
		if err != nil {
			return err
		}
		_, err = w.Write(data)
		return err
	}
	if err = raw("manifest.json", manifestBytes.Bytes()); err != nil {
		return err
	}
	// A signed bundle carries the signature of the manifest's exact bytes,
	// which list every other entry's SHA-256, and the key that made it.
	var signed *secure.SignedAudit
	if *signingKey != "" {
		if signed, err = secure.SignAuditPayloadFormat(*signingKey, manifestBytes.Bytes(), secure.SupportBundleFormat); err != nil {
			return fmt.Errorf("signing the bundle manifest: %w", err)
		}
		if err = raw("manifest.sig", signed.Signature); err != nil {
			return err
		}
		if err = raw("signer-public.pem", []byte(signed.PublicKeyPEM)); err != nil {
			return err
		}
	}
	if err = zw.Close(); err != nil {
		return err
	}
	if err = protectedfs.SealReadOnly(tmp); err != nil {
		return err
	}
	if err = tmp.Sync(); err != nil {
		return err
	}
	if err = tmp.Close(); err != nil {
		return err
	}
	if err = os.Link(tmp.Name(), *output); err != nil {
		return errors.New("cannot publish the bundle without overwriting; check the output path")
	}
	if err = os.Remove(tmp.Name()); err != nil {
		return err
	}
	if err = syncDir(dir); err != nil {
		return err
	}
	summary := map[string]any{"output": *output, "entries": len(manifest.Entries) + 1, "logs": manifest.Logs, "redactions": manifest.Redactions, "signed": signed != nil}
	if signed != nil {
		summary["signer_key_sha256_der"] = signed.KeyFingerprint
	}
	if system.Database != nil {
		summary["database"] = map[string]any{"reachable": system.Database.Reachable, "failed_check": system.Database.FailedCheck,
			"applied_schema_version": system.Database.AppliedSchema, "binary_schema_version": system.Database.BinarySchema}
	}
	return json.NewEncoder(stdout).Encode(summary)
}

type countingWriter struct{ n int64 }

func (c *countingWriter) Write(p []byte) (int, error) {
	c.n += int64(len(p))
	return len(p), nil
}

// copyRedactedLog writes the last max bytes of a regular log file, as it was
// when opened, to w, starting at a whole line, with every line redacted.
// Lines longer than 1 MiB are shortened; private key blocks are dropped.
func copyRedactedLog(path string, max int64, w io.Writer) (supportLog, error) {
	out := supportLog{Redactions: redact.Counts{}}
	f, err := os.Open(path)
	if err != nil {
		return out, errors.New("cannot open the log file")
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return out, errors.New("a log file must be a regular file")
	}
	out.SourceBytes = info.Size()
	if out.SourceBytes > max {
		out.FromOffset, out.Truncated = out.SourceBytes-max, true
	}
	if _, err = f.Seek(out.FromOffset, io.SeekStart); err != nil {
		return out, err
	}
	r := bufio.NewReaderSize(io.LimitReader(f, out.SourceBytes-out.FromOffset), 64<<10)
	if out.Truncated {
		// Start at the first whole line after the cut.
		for {
			_, prefix, err := r.ReadLine()
			if err != nil {
				return out, nil
			}
			if !prefix {
				break
			}
		}
	}
	red := redact.New()
	bw := bufio.NewWriter(w)
	for {
		line, long, err := readBoundedLine(r)
		if errors.Is(err, io.EOF) && line == "" {
			break
		}
		if err != nil && !errors.Is(err, io.EOF) {
			return out, err
		}
		if long {
			out.LongLines++
		}
		if !utf8.ValidString(line) {
			line = strings.ToValidUTF8(line, "�")
		}
		redacted, keep := red.Line(line)
		if !keep {
			out.Dropped++
		} else {
			out.Lines++
			if long {
				redacted += " [line shortened]"
			}
			if _, err = bw.WriteString(redacted + "\n"); err != nil {
				return out, err
			}
		}
		if errors.Is(err, io.EOF) {
			break
		}
	}
	out.Redactions = red.Counts
	return out, bw.Flush()
}

// readBoundedLine reads one line without its newline, keeping at most
// supportMaxLineSize bytes of it and discarding the rest.
func readBoundedLine(r *bufio.Reader) (string, bool, error) {
	var b strings.Builder
	long := false
	for {
		chunk, prefix, err := r.ReadLine()
		if b.Len()+len(chunk) > supportMaxLineSize {
			chunk = chunk[:max(0, supportMaxLineSize-b.Len())]
			long = true
		}
		b.Write(chunk)
		if err != nil {
			return b.String(), long, err
		}
		if !prefix {
			return strings.TrimSuffix(b.String(), "\r"), long, nil
		}
	}
}

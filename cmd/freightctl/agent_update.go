package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strconv"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/protectedfs"
	"github.com/ctlplne/freightctl/internal/store"
)

// Signed agent updates (docs/agents.md). The release builder signs a small
// manifest with an Ed25519 key; the agent host's operator pins the public
// key at enrollment. The server only carries the manifest and the binary,
// so it cannot make an agent run bytes the release key did not sign, and a
// replayed older manifest is refused because the agent remembers the
// release it installed.
//
// Installing never re-executes in place: the agent stages the verified
// binary under releases/<N>/, points the `current` symlink at it in one
// rename, records the release, reports, and exits with status 75 so the
// service manager (systemd, launchd, a Windows service wrapper) starts
// `<state-dir>/current` again.

const (
	agentReleaseKeyName = "release-key.pem"
	agentReleaseName    = "release.json"
	agentCurrentName    = "current"
	agentReleasesDir    = "releases"
	// AgentRestartStatus is EX_TEMPFAIL: "start me again".
	agentRestartStatus = 75
	// agentRefusedStatus is EX_CONFIG: the server refused this agent's
	// credentials (revoked, or rotated to a credential it never held).
	// Starting it again cannot help, so service units must not restart it.
	agentRefusedStatus = 78
)

// agentVersion is set at build time with
// -ldflags "-X main.agentVersion=v1.2.3"; otherwise the VCS revision is used.
var agentVersion string

// errAgentRestart asks main to exit with agentRestartStatus.
var errAgentRestart = errors.New("installed a new agent release; exiting with status 75 so the service manager starts the new release")

func exitStatus(err error) int {
	if errors.Is(err, errAgentRestart) {
		return agentRestartStatus
	}
	if errors.Is(err, errAgentRefused) {
		return agentRefusedStatus
	}
	return 1
}

// agentInstalled is the agent's record of the release that `current`
// points at; the no-downgrade rule compares against it.
type agentInstalled struct {
	Release int64  `json:"release"`
	Version string `json:"version"`
	File    string `json:"file"`
	SHA256  string `json:"sha256"`
}

func readInstalled(dir string) (agentInstalled, error) {
	var r agentInstalled
	data, err := os.ReadFile(filepath.Join(dir, agentReleaseName))
	if errors.Is(err, fs.ErrNotExist) {
		return r, nil
	}
	if err != nil {
		return r, err
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if d.Decode(&r) != nil || r.Release < 1 {
		return r, errors.New("release.json in the state directory is not a release record")
	}
	return r, nil
}

// replaceFile writes data to a private temporary file and renames it over
// name, so readers see the old or the new record, never half of one.
func replaceFile(dir, name string, data []byte) error {
	temp := filepath.Join(dir, "."+name+"."+secure.NewID())
	f, err := protectedfs.CreateExclusive(temp)
	if err != nil {
		return err
	}
	defer os.Remove(temp)
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		err = os.Rename(temp, filepath.Join(dir, name))
	}
	if err != nil {
		return err
	}
	return syncDir(dir)
}

// update fetches the signed manifest named by the job, checks it against
// the pinned key, the platform and the installed release, then downloads,
// checks, stages and activates the binary.
func (a *agentRun) update(ctx context.Context, job store.AgentJob, report *store.AgentJobReport) error {
	pinned, err := os.ReadFile(a.path(agentReleaseKeyName))
	if err != nil {
		return errors.New("release_key_missing: this agent host pinned no release key (agent-enroll --release-key-file)")
	}
	signed, _, err := a.download(ctx, job.RemotePath, secure.MaxSignedAgentRelease, nil)
	if err != nil {
		return err
	}
	release, err := secure.VerifyAgentRelease(pinned, signed.Bytes())
	switch {
	case errors.Is(err, secure.ErrAgentReleaseKey):
		return errors.New("release_untrusted_key: the manifest was not signed by the pinned release key")
	case errors.Is(err, secure.ErrAgentReleaseSignature):
		return errors.New("release_signature_invalid: the manifest's signature does not match its bytes")
	case err != nil:
		return errors.New("release_manifest_invalid: the manifest is not a freightctl-agent-release-v1 manifest")
	}
	if platform := agentPlatform(); release.Platform != platform {
		return fmt.Errorf("release_platform_mismatch: release %d is for %s, this agent runs on %s", release.Release, release.Platform, platform)
	}
	installed, err := readInstalled(a.dir)
	if err != nil {
		return err
	}
	file := store.AgentJobFile{Name: release.File, Size: release.Size, SHA256: release.SHA256}
	switch {
	case release.Release == installed.Release && release.SHA256 == installed.SHA256 && release.File == installed.File:
		file.Outcome = "current"
		report.Files = append(report.Files, file)
		if a.startRelease < installed.Release {
			a.requestRestart()
		}
		return nil
	case release.Release <= installed.Release:
		return fmt.Errorf("release_downgrade_refused: release %d is not newer than installed release %d", release.Release, installed.Release)
	}
	if release.Size > a.maxFile {
		return fmt.Errorf("release_too_large: %d bytes is over this agent's --max-file-bytes", release.Size)
	}

	// Stage under releases/<N>/ in the private state directory. A partial
	// file from an interrupted attempt is replaced, never trusted.
	staging := filepath.Join(a.dir, agentReleasesDir, strconv.FormatInt(release.Release, 10))
	for _, d := range []string{filepath.Join(a.dir, agentReleasesDir), staging} {
		if err = os.Mkdir(d, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
			return err
		}
	}
	partial := filepath.Join(staging, "."+release.File+".partial")
	os.Remove(partial)
	out, err := os.OpenFile(partial, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o700)
	if err != nil {
		return err
	}
	defer os.Remove(partial)
	remote := path.Join(path.Dir(job.RemotePath), release.File)
	_, n, err := a.download(ctx, remote, release.Size, &release.SHA256, out)
	if err == nil {
		err = out.Sync()
	}
	if closeErr := out.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if n != release.Size {
		return errors.New("release_digest_mismatch: the binary is not the size the manifest signed")
	}
	if err = os.Rename(partial, filepath.Join(staging, release.File)); err != nil {
		return err
	}
	if err = syncDir(staging); err != nil {
		return err
	}
	// Activate: a new symlink renamed over `current` in one step, then the
	// record. A crash between the two leaves `current` on the new release and
	// the record on the old one; the retried job installs again, harmlessly.
	link := filepath.Join(a.dir, "."+agentCurrentName+"."+secure.NewID())
	if err = os.Symlink(filepath.Join(agentReleasesDir, strconv.FormatInt(release.Release, 10), release.File), link); err != nil {
		return err
	}
	if err = os.Rename(link, filepath.Join(a.dir, agentCurrentName)); err != nil {
		os.Remove(link)
		return err
	}
	if err = syncDir(a.dir); err != nil {
		return err
	}
	record, _ := json.Marshal(agentInstalled{Release: release.Release, Version: release.Version, File: release.File, SHA256: release.SHA256})
	if err = replaceFile(a.dir, agentReleaseName, record); err != nil {
		return err
	}
	a.log.Info("agent release installed", "release", release.Release, "version", release.Version, "sha256", release.SHA256)
	file.Outcome = "installed"
	report.Files = append(report.Files, file)
	a.requestRestart()
	return nil
}

// download reads one remote file of at most max bytes. With want it
// refuses a different server digest before reading and checks the bytes
// read; with an out writer it streams there, otherwise it returns the
// bytes. 5xx answers and broken transfers are transient.
func (a *agentRun) download(ctx context.Context, remote string, max int64, want *string, out ...io.Writer) (*bytes.Buffer, int64, error) {
	resp, err := a.send(ctx, func() (*http.Request, error) {
		return http.NewRequest(http.MethodGet, a.client.prefix+"/namespace/file?path="+url.QueryEscape(remote), nil)
	})
	if err != nil {
		return nil, 0, fmt.Errorf("%w: %v", errJobTransient, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		data, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<10))
		err = fmt.Errorf("download of %s answered %d %s", remote, resp.StatusCode, refusalCode(data))
		if resp.StatusCode/100 == 5 {
			err = fmt.Errorf("%w: %v", errJobTransient, err)
		}
		return nil, 0, err
	}
	digest := resp.Header.Get("X-Content-SHA256")
	if resp.ContentLength < 0 || resp.ContentLength > max || len(digest) != 64 {
		return nil, 0, fmt.Errorf("release_download_refused: %s is %d bytes (at most %d) or carries no digest", remote, resp.ContentLength, max)
	}
	if want != nil && digest != *want {
		return nil, 0, errors.New("release_digest_mismatch: the server's file is not the one the manifest signed")
	}
	buf := &bytes.Buffer{}
	var w io.Writer = buf
	if len(out) == 1 {
		w = out[0]
	}
	h := secure.NewDigest()
	n, err := io.Copy(io.MultiWriter(w, h), io.LimitReader(resp.Body, resp.ContentLength+1))
	if err != nil || n != resp.ContentLength {
		return nil, n, fmt.Errorf("%w: download of %s broke after %d bytes: %v", errJobTransient, remote, n, err)
	}
	if got := fmt.Sprintf("%x", h.Sum(nil)); got != digest || want != nil && got != *want {
		return nil, n, errors.New("release_digest_mismatch: downloaded bytes do not match the expected SHA-256")
	}
	return buf, n, nil
}

func agentPlatform() string { return runtime.GOOS + "/" + runtime.GOARCH }

func (a *agentRun) requestRestart() {
	a.restart.Store(true)
	select {
	case a.wake <- struct{}{}:
	default:
	}
}

// runAgentRelease signs (agent-release-sign) or makes the key for
// (agent-release-keygen) agent releases. Both run where releases are built,
// never on the agent host or the server.
func runAgentRelease(command string, args []string, stdout, stderr io.Writer) error {
	f := flag.NewFlagSet(command, flag.ContinueOnError)
	f.SetOutput(stderr)
	privateKey := f.String("private-key", "", "Ed25519 release signing key (PKCS8 PEM, protected file)")
	publicKey := f.String("public-key", "", "agent-release-keygen: new file for the public key agents pin")
	binary := f.String("binary", "", "agent-release-sign: the release's freightctl binary")
	number := f.Int64("release", 0, "agent-release-sign: release number, higher than every earlier release")
	version := f.String("version", "", "agent-release-sign: version text the release reports")
	platform := f.String("platform", agentPlatform(), "agent-release-sign: GOOS/GOARCH the binary runs on")
	output := f.String("output", "", "agent-release-sign: new file for the signed manifest")
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() != 0 || *privateKey == "" {
		return errors.New(command + " needs --private-key")
	}
	if command == "agent-release-keygen" {
		if *publicKey == "" {
			return errors.New("agent-release-keygen needs --public-key")
		}
		if err := secure.GenerateAuditIdentity(*privateKey, *publicKey); err != nil {
			return err
		}
		return json.NewEncoder(stdout).Encode(map[string]string{"public_key": *publicKey,
			"next_action": "Keep the private key offline with the release builder; give the public key to agent hosts for agent-enroll --release-key-file"})
	}
	if *binary == "" || *output == "" || *number < 1 || *version == "" {
		return errors.New("agent-release-sign needs --binary, --release, --version and --output")
	}
	in, err := os.Open(*binary)
	if err != nil {
		return err
	}
	defer in.Close()
	h := secure.NewDigest()
	size, err := io.Copy(h, io.LimitReader(in, secure.MaxAgentReleaseSize+1))
	if err != nil {
		return err
	}
	signed, err := secure.SignAgentRelease(*privateKey, secure.AgentRelease{Release: *number, Version: *version, Platform: *platform,
		File: filepath.Base(*binary), SHA256: fmt.Sprintf("%x", h.Sum(nil)), Size: size})
	if err != nil {
		return err
	}
	if err = writeArtifact(*output, signed); err != nil {
		return err
	}
	return json.NewEncoder(stdout).Encode(map[string]any{"manifest": *output, "release": *number, "file": filepath.Base(*binary), "sha256": fmt.Sprintf("%x", h.Sum(nil)), "size": size,
		"next_action": "Upload the binary and the manifest into the same folder of the agent's namespace, then queue an update job naming the manifest"})
}

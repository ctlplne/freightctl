package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"syscall"

	"golang.org/x/text/cases"
	"strconv"
	"strings"
	"time"

	"github.com/ctlplne/freightctl/internal/accel"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/durablefs"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/ctlplne/freightctl/internal/vpath"
)

// freightctl sync keeps one local folder and one freightctl folder in step,
// like two copies of a shared binder kept by two people. A small state file
// remembers the last version both sides agreed on (the "base"). Each run
// compares both sides with that base:
//
//   - changed on one side only: copy it to the other side, guarded by the
//     exact remote revision or create-only, so a change that lands meanwhile
//     is never overwritten;
//   - changed on both sides differently: a conflict. Nothing is overwritten;
//     the remote version is saved next to the local file as a conflict copy
//     and the run asks for a decision (--keep-local, or make the local file
//     match the remote one);
//   - deleted on one side: reported, never propagated on its own. Deleting
//     data needs a person's explicit decision: --delete-remote or
//     --delete-local names one reported deletion, and sync carries out
//     exactly that one, only while the other side still holds the agreed
//     version.
//
// It speaks only the ordinary HTTPS namespace API with the caller's own
// credential, so every copy is an ordinary custody revision with the same
// permissions, intake checks, events and sharing as any other upload.
//
// One sync at a time holds a state file: each run takes an operating-system
// lock beside it, so a background watcher (--every) and a run started by
// hand never replace each other's state.
//
// A file larger than one piece (syncPiece) moves piece by piece, like a
// long letter posted as numbered pages: each page is its own request,
// re-sent on a fresh connection if one is cut, and the whole letter counts
// only when every page has arrived and the SHA-256 of the whole matches.
// Upward that is a segmented upload ticket, recorded in the state before
// any page moves; downward it is ranged reads of the exact revision into a
// hidden partial file with a journal. A stopped run's next run sends or
// fetches only the missing pages, and no single request has to outlast
// the server's request deadline.

const (
	syncSchema     = 1
	syncStateName  = ".freightctl-sync.json"
	syncReserved   = ".freightctl-sync"
	syncMaxEntries = 10000
	syncMaxDepth   = 32
	syncMaxFile    = 10 << 30
	syncPageLimit  = 100
	// syncPartPrefix names sync's own temporary files inside the local
	// folder. They are never synced, and after a clean run sync removes
	// the ones no file needs any more.
	syncPartPrefix = ".freightctl-part-"
	// syncMaxApproved bounds the deletions one run carries out on a
	// person's say-so, per side.
	syncMaxApproved = 100
)

// syncPiece is the size of each piece a large file moves in: at 4 MiB one
// piece crosses a 1 Mbit/s link in about 34 seconds, well inside the
// server's 90-second request deadline. Files no larger than one piece move
// in a single request. A variable so tests can use smaller pieces.
var syncPiece int64 = 4 << 20

var errSyncInput = errors.New("sync needs an https URL, tenant and partner UUIDs, a 64-character token file, an existing local folder and a canonical remote folder")
var errSyncBusy = errors.New("another freightctl sync is using this state file; wait for it to finish or stop it")
var errSyncEvery = errors.New("--every runs unattended: it takes 1s to 24h and no --keep-local, --delete-remote or --delete-local; approve those in a single run")
var errSyncStopped = errors.New("sync stopped by a signal")
var errSyncState = errors.New("sync state belongs to another tenant, partner, remote folder or local folder; use a separate --state-file")

type syncOptions struct {
	Base, Tenant, Partner, Token, CA string
	Local, Remote, State, KeepLocal  string
	// DeleteRemote and DeleteLocal are deletions a person approved after
	// reading a report: a file deleted locally whose remote copy may go
	// too, and a file deleted remotely whose local copy may go too.
	DeleteRemote, DeleteLocal []string
	Timeout                   time.Duration
	// Every, when set, keeps sync running: one run, then a wait of Every,
	// until a signal stops it.
	Every time.Duration
	// Rehash reads every local file, trusting no stamp.
	Rehash bool
}

type syncBase struct {
	FileID   string        `json:"file_id"`
	Revision int64         `json:"revision"`
	SHA256   string        `json:"sha256"`
	Size     int64         `json:"size_bytes"`
	Conflict *syncConflict `json:"conflict,omitempty"`
	// Local is the local file's stamp when sync last read it and found the
	// agreed bytes. While the file still carries it, sync does not read it
	// again.
	Local *syncStamp `json:"local_stamp,omitempty"`
}

// syncStamp is what the kernel said about a local file when sync read its
// bytes: size, modification and change times (nanoseconds), inode and
// device, and when the read began. Like the seal on a weighed parcel: while
// the seal is intact, the parcel need not be weighed again.
type syncStamp struct {
	Size   int64  `json:"size_bytes"`
	Mtime  int64  `json:"mtime_ns"`
	Ctime  int64  `json:"ctime_ns"`
	Inode  uint64 `json:"inode"`
	Device uint64 `json:"device"`
	At     int64  `json:"read_at_ns"`
}

// syncSettle is how far before a read a file's times must lie for its
// stamp to be trusted later. Some file systems keep times in steps of up
// to two seconds, so a file written in the same step as the read could be
// written again without its times moving; such a file is read again on
// the next run, as git does for its index.
const syncSettle = 2 * time.Second

// holds reports whether a file stat'd as now still carries stamp s, and s
// was taken safely after the file's last write.
func (s *syncStamp) holds(now syncStamp) bool {
	return s != nil && s.Size == now.Size && s.Mtime == now.Mtime && s.Ctime == now.Ctime && s.Inode == now.Inode && s.Device == now.Device &&
		s.Mtime < s.At-int64(syncSettle) && s.Ctime < s.At-int64(syncSettle)
}

type syncConflict struct {
	RemoteFileID   string `json:"remote_file_id"`
	RemoteRevision int64  `json:"remote_revision"`
	LocalSHA256    string `json:"local_sha256"`
	Copy           string `json:"conflict_copy"`
}

type syncState struct {
	Schema  int                 `json:"schema_version"`
	Tenant  string              `json:"tenant"`
	Partner string              `json:"partner"`
	Remote  string              `json:"remote_folder"`
	Local   string              `json:"local_folder"`
	Entries map[string]syncBase `json:"entries"`
	// Uploads are the upload tickets of large files still moving, by path:
	// the next run continues a ticket that still describes the file and
	// its remote base, and stops one that does not instead of leaving it
	// open on the server.
	Uploads map[string]syncUpload `json:"uploads,omitempty"`
}

type syncUpload struct {
	UploadID string `json:"upload_id"`
	SHA256   string `json:"sha256"`
	// Prior is the remote revision the upload replaces, or "new".
	Prior string `json:"prior"`
}

type syncChange struct {
	Path     string `json:"path"`
	FileID   string `json:"file_id"`
	Revision int64  `json:"revision"`
	SHA256   string `json:"sha256"`
}

type syncSkip struct {
	Path   string `json:"path"`
	Reason string `json:"reason"`
}

type syncReport struct {
	Result                 string         `json:"result"`
	Uploaded               []syncChange   `json:"uploaded"`
	Downloaded             []syncChange   `json:"downloaded"`
	Resolved               []syncChange   `json:"resolved"`
	Conflicts              []syncConflict `json:"conflicts"`
	PendingLocalDeletions  []string       `json:"pending_local_deletions"`
	PendingRemoteDeletions []string       `json:"pending_remote_deletions"`
	Skipped                []syncSkip     `json:"skipped"`
	Unchanged              int            `json:"unchanged"`
	// Hashed counts the local files this run read to learn their bytes;
	// the rest still carried the stamp of their agreed version.
	Hashed int `json:"hashed"`
	// DeletedRemote and DeletedLocal are the approved deletions carried out.
	DeletedRemote []string `json:"deleted_remote"`
	DeletedLocal  []string `json:"deleted_local"`
}

type syncLocal struct {
	Size   int64
	SHA256 string
	// Stamp is the file's stamp when this run read it, or the stamp it
	// still carries; nil where the system has none to give.
	Stamp *syncStamp
}

type syncRun struct {
	ctx    context.Context
	client *http.Client
	o      syncOptions
	bearer string
	state  *syncState
	report *syncReport
	dirs   map[string]bool // remote folders known to exist
	// approved maps a path to the side a person approved deleting it from
	// ("remote" or "local"), checked against this run's view before the pass.
	approved map[string]string
	// token and caPEM let piece transfers open their own connections.
	token, caPEM []byte
	// tickets are the paths whose upload ticket this run used; partials are
	// the temporary download names it used; leftovers are the temporary
	// files found in the local folder. A clean run stops unused tickets and
	// removes unused leftovers.
	tickets   map[string]bool
	partials  map[string]bool
	leftovers []string
	// sealed is set when this run stamped an agreed file, so the stamps are
	// saved even if nothing else changes.
	sealed bool
}

func runSync(args []string, stdout io.Writer) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return runSyncContext(ctx, args, stdout)
}

// runSyncContext runs sync until done, or, with --every, until ctx ends.
func runSyncContext(ctx context.Context, args []string, stdout io.Writer) error {
	f := flag.NewFlagSet("sync", flag.ContinueOnError)
	o := syncOptions{}
	f.StringVar(&o.Base, "url", "", "https origin of the freightctl listener")
	f.StringVar(&o.Tenant, "tenant", "", "tenant UUID")
	f.StringVar(&o.Partner, "partner", "", "partner UUID")
	f.StringVar(&o.Token, "token-file", ".private/partner.token", "protected credential reference")
	f.StringVar(&o.CA, "ca-file", "", "PEM CA bundle trusted for the listener, in addition to system roots")
	f.StringVar(&o.Local, "local", "", "local folder to keep in step")
	f.StringVar(&o.Remote, "remote", "", "freightctl folder, relative to the credential's root, such as /team")
	f.StringVar(&o.State, "state-file", "", "sync state file; default <local>/"+syncStateName)
	f.StringVar(&o.KeepLocal, "keep-local", "", "resolve one recorded conflict by uploading the local file over the remote revision the conflict saw (path relative to --local, using /)")
	approve := func(list *[]string, flagName string) func(string) error {
		return func(v string) error {
			if len(*list) >= syncMaxApproved {
				return fmt.Errorf("at most %d --%s paths per run", syncMaxApproved, flagName)
			}
			*list = append(*list, v)
			return nil
		}
	}
	f.Func("delete-remote", "after reading a report: delete the remote copy of one file listed in pending_local_deletions (deleted here), only if it is still the agreed revision; path relative to --local, using /; repeatable", approve(&o.DeleteRemote, "delete-remote"))
	f.Func("delete-local", "after reading a report: delete the local copy of one file listed in pending_remote_deletions (deleted there), only if it still holds the agreed bytes; path relative to --local, using /; repeatable", approve(&o.DeleteLocal, "delete-local"))
	f.DurationVar(&o.Timeout, "timeout", 10*time.Minute, "whole-run deadline, 1s to 6h")
	f.DurationVar(&o.Every, "every", 0, "keep running: repeat the sync this often (1s to 24h) until interrupted, printing one JSON report per run")
	f.BoolVar(&o.Rehash, "rehash", false, "read every local file, instead of trusting files whose size, times, inode and device are unchanged since sync last read them")
	if err := f.Parse(args); err != nil {
		return err
	}
	u, err := url.Parse(o.Base)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" ||
		!store.ValidID(o.Tenant) || !store.ValidID(o.Partner) || o.Timeout < time.Second || o.Timeout > 6*time.Hour || o.Local == "" {
		return errSyncInput
	}
	if o.Every != 0 && (o.Every < time.Second || o.Every > 24*time.Hour || o.KeepLocal != "" || len(o.DeleteRemote) > 0 || len(o.DeleteLocal) > 0) {
		return errSyncEvery
	}
	o.Base = u.Scheme + "://" + u.Host
	if o.Remote, err = vpath.Canonical(o.Remote); err != nil || o.Remote != norm(o.Remote) {
		return errSyncInput
	}
	if o.Local, err = filepath.Abs(o.Local); err != nil {
		return errSyncInput
	}
	if info, err := os.Lstat(o.Local); err != nil || !info.IsDir() {
		return errSyncInput
	}
	if o.State == "" {
		o.State = filepath.Join(o.Local, syncStateName)
	}
	client, err := canaryClient(canaryOptions{Base: o.Base, Tenant: o.Tenant, Partner: o.Partner, CA: o.CA, Size: 1, Timeout: time.Minute})
	if err != nil {
		return err
	}
	client.Timeout = 0 // the run context bounds every request
	token, err := secure.ReadSecret(o.Token, 64)
	if err != nil {
		return err
	}
	defer token.Close()
	if len(token.Bytes) != 64 {
		return errSyncInput
	}
	var caPEM []byte
	if o.CA != "" {
		if caPEM, err = os.ReadFile(o.CA); err != nil {
			return err
		}
	}
	release, err := lockSyncState(o.State)
	if err != nil {
		return err
	}
	defer release()
	for {
		// Each run reads the state afresh and prints one report line.
		state, err := loadSyncState(o)
		if err != nil {
			return err
		}
		runCtx, cancel := context.WithTimeout(ctx, o.Timeout)
		r := &syncRun{ctx: runCtx, client: client, o: o, bearer: "Bearer " + string(token.Bytes), state: state, dirs: map[string]bool{o.Remote: true},
			report: &syncReport{Uploaded: []syncChange{}, Downloaded: []syncChange{}, Resolved: []syncChange{}, Conflicts: []syncConflict{}, PendingLocalDeletions: []string{}, PendingRemoteDeletions: []string{}, Skipped: []syncSkip{},
				DeletedRemote: []string{}, DeletedLocal: []string{}}, approved: map[string]string{},
			token: token.Bytes, caPEM: caPEM, tickets: map[string]bool{}, partials: map[string]bool{}}
		runErr := r.run()
		cancel()
		switch {
		case runErr != nil && ctx.Err() != nil:
			r.report.Result, runErr = "stopped", errSyncStopped
		case runErr != nil:
			r.report.Result = "failed"
		case len(r.report.Conflicts) > 0 || len(r.report.PendingLocalDeletions) > 0 || len(r.report.PendingRemoteDeletions) > 0 || len(r.report.Skipped) > 0:
			r.report.Result = "attention"
		default:
			r.report.Result = "synced"
		}
		if err := json.NewEncoder(stdout).Encode(r.report); err != nil {
			return err
		}
		if o.Every == 0 {
			return runErr
		}
		// A watcher keeps going after a failed run (a network outage, a busy
		// server) and tries again at the next interval, but stops when the
		// server refuses the credential itself: retrying cannot fix that.
		var refused *syncRefusal
		if errors.As(runErr, &refused) && (refused.Status == http.StatusUnauthorized || refused.Status == http.StatusForbidden) {
			return runErr
		}
		if errors.Is(runErr, errSyncStopped) {
			return nil
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(o.Every):
		}
	}
}

// lockSyncState takes the state file's lock (beside it, named after it, so
// inside the local folder it is never synced) for the whole process.
func lockSyncState(state string) (func(), error) {
	f, err := os.OpenFile(state+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if busy, err := lockFile(f); err != nil {
		f.Close()
		if busy {
			return nil, errSyncBusy
		}
		return nil, fmt.Errorf("cannot lock the sync state: %w", err)
	}
	return func() { f.Close() }, nil
}

func norm(v string) string { c, _ := vpath.Canonical(v); return c }

func loadSyncState(o syncOptions) (*syncState, error) {
	s := &syncState{Schema: syncSchema, Tenant: o.Tenant, Partner: o.Partner, Remote: o.Remote, Local: o.Local, Entries: map[string]syncBase{}, Uploads: map[string]syncUpload{}}
	raw, err := os.ReadFile(o.State)
	if errors.Is(err, fs.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	var saved syncState
	d := json.NewDecoder(strings.NewReader(string(raw)))
	d.DisallowUnknownFields()
	if err = d.Decode(&saved); err != nil || saved.Schema != syncSchema || saved.Entries == nil {
		return nil, errors.New("sync state file is not a valid schema 1 state")
	}
	if saved.Tenant != o.Tenant || saved.Partner != o.Partner || saved.Remote != o.Remote || saved.Local != o.Local {
		return nil, errSyncState
	}
	for _, u := range saved.Uploads {
		if !store.ValidID(u.UploadID) || len(u.SHA256) != 64 || u.Prior != "new" && !syncRevision.MatchString(u.Prior) {
			return nil, errors.New("sync state file is not a valid schema 1 state")
		}
	}
	if saved.Uploads == nil {
		saved.Uploads = map[string]syncUpload{}
	}
	return &saved, nil
}

var syncRevision = regexp.MustCompile(`^[1-9][0-9]{0,18}$`)

// save replaces the state file atomically after every change, so a stopped
// run resumes from what actually happened.
func (r *syncRun) save() error {
	raw, err := json.MarshalIndent(r.state, "", " ")
	if err != nil {
		return err
	}
	tmp := r.o.State + ".part"
	_ = os.Remove(tmp)
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err = f.Write(append(raw, '\n')); err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, r.o.State)
	}
	if err == nil {
		err = syncDir(filepath.Dir(r.o.State))
	}
	return err
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	if err = durablefs.SyncDirectory(d); err != nil && !errors.Is(err, os.ErrInvalid) {
		return err
	}
	return nil
}

func (r *syncRun) run() error {
	remote, err := r.listRemote()
	if err != nil {
		return err
	}
	local, err := r.walkLocal()
	if err != nil {
		return err
	}
	if r.sealed {
		if err = r.save(); err != nil {
			return err
		}
	}
	if r.o.KeepLocal != "" {
		if err = r.keepLocal(remote, local); err != nil {
			return err
		}
	}
	names := map[string]bool{}
	for p := range remote {
		names[p] = true
	}
	for p := range local {
		names[p] = true
	}
	for p := range r.state.Entries {
		names[p] = true
	}
	ordered := make([]string, 0, len(names))
	for p := range names {
		ordered = append(ordered, p)
	}
	sort.Strings(ordered)
	clash := caseClashes(ordered)
	if err = r.approveDeletions(remote, local, clash); err != nil {
		return err
	}
	for _, p := range ordered {
		if err := r.ctx.Err(); err != nil {
			return err
		}
		// Names that differ only in case are one file on a Windows or macOS
		// disk: sync will not guess which is meant, so every name in the
		// group waits, unchanged on both sides, until a person removes or
		// renames all but one.
		if clash[p] && (remote[p] != nil || local[p] != nil) {
			r.report.Skipped = append(r.report.Skipped, syncSkip{Path: p, Reason: "names_differ_only_in_case"})
			continue
		}
		if err := r.one(p, remote[p], local[p]); err != nil {
			return fmt.Errorf("%s: %w", p, err)
		}
	}
	return r.tidy()
}

// tidy runs only after every path was handled without an error. An upload
// ticket this run did not use belongs to a file that no longer needs it
// (deleted, changed on the other side, or settled another way), so it is
// stopped rather than left open on the server; a partial download this run
// did not use is for a revision no longer wanted, so it is removed. After
// a failed or stopped run both stay, for the next run to continue.
func (r *syncRun) tidy() error {
	paths := make([]string, 0, len(r.state.Uploads))
	for rel := range r.state.Uploads {
		if !r.tickets[rel] {
			paths = append(paths, rel)
		}
	}
	sort.Strings(paths)
	for _, rel := range paths {
		if err := r.abortUpload(r.state.Uploads[rel].UploadID); err != nil {
			return fmt.Errorf("%s: %w", rel, err)
		}
		delete(r.state.Uploads, rel)
		if err := r.save(); err != nil {
			return err
		}
	}
	for _, p := range r.leftovers {
		name := filepath.Base(p)
		if r.partials[strings.TrimSuffix(strings.TrimSuffix(name, accel.JournalSuffix), accel.PartialSuffix)] {
			continue
		}
		if err := os.Remove(p); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	return nil
}

// abortUpload stops one upload ticket. A ticket already completed, stopped
// or gone leaves nothing open, so those answers count as done.
func (r *syncRun) abortUpload(id string) error {
	resp, err := r.request("POST", "/uploads/"+id+"/abort", nil, nil, map[string]string{"Idempotency-Key": "sync-abort-" + id})
	if err != nil {
		return err
	}
	var ignored map[string]any
	err = decodeJSON(resp, 1<<20, &ignored)
	var refused *syncRefusal
	if errors.As(err, &refused) && (refused.Status == http.StatusNotFound || refused.Status == http.StatusConflict) {
		return nil
	}
	return err
}

// caseClashes names every path that shares a spelling, ignoring case, with
// a different path, itself or through any of its folders: /Report.csv and
// /report.csv, or /Dir/a.txt and /dir/b.txt. Like two pupils with the same
// name read aloud from a register, a case-insensitive disk cannot tell them
// apart. Case is compared by Unicode case folding.
func caseClashes(paths []string) map[string]bool {
	fold := cases.Fold()
	spellings := map[string]map[string]bool{}
	prefixes := func(p string) []string {
		var out []string
		for i := 1; i < len(p); i++ {
			if p[i] == '/' {
				out = append(out, p[:i])
			}
		}
		return append(out, p)
	}
	for _, p := range paths {
		for _, prefix := range prefixes(p) {
			key := fold.String(prefix)
			if spellings[key] == nil {
				spellings[key] = map[string]bool{}
			}
			spellings[key][prefix] = true
		}
	}
	clash := map[string]bool{}
	for _, p := range paths {
		for _, prefix := range prefixes(p) {
			if len(spellings[fold.String(prefix)]) > 1 {
				clash[p] = true
				break
			}
		}
	}
	return clash
}

func (r *syncRun) one(rel string, remote *store.PathEntry, local *syncLocal) error {
	base, known := r.state.Entries[rel]
	switch {
	case remote == nil && local == nil:
		if known {
			delete(r.state.Entries, rel)
			return r.save()
		}
		return nil
	case !known && remote == nil:
		return r.upload(rel, local, nil)
	case !known && local == nil:
		return r.download(rel, remote, "", false)
	case !known:
		// Present on both sides with no agreed version: compare bytes.
		return r.conflict(rel, remote, local)
	case local == nil:
		if remote.FileID == base.FileID {
			if r.approved[rel] == "remote" {
				return r.deleteRemote(rel, remote, base)
			}
			r.report.PendingLocalDeletions = append(r.report.PendingLocalDeletions, rel)
			return nil
		}
		// Deleted here but changed there: bring the newer remote file back
		// rather than lose it; the deletion is not propagated either way.
		return r.download(rel, remote, "", false)
	case remote == nil:
		if local.SHA256 == base.SHA256 {
			if r.approved[rel] == "local" {
				return r.deleteLocal(rel, base)
			}
			r.report.PendingRemoteDeletions = append(r.report.PendingRemoteDeletions, rel)
			return nil
		}
		return r.upload(rel, local, nil)
	}
	localChanged, remoteChanged := local.SHA256 != base.SHA256, remote.FileID != base.FileID
	switch {
	case !localChanged && !remoteChanged:
		if base.Conflict != nil {
			base.Conflict = nil
			r.state.Entries[rel] = base
			return r.save()
		}
		r.report.Unchanged++
		return nil
	case localChanged && !remoteChanged:
		revision := remote.Revision
		return r.upload(rel, local, &revision)
	case !localChanged && remoteChanged:
		return r.download(rel, remote, base.SHA256, true)
	}
	return r.conflict(rel, remote, local)
}

// conflict fetches the remote bytes once. Equal bytes become the agreed
// base; different bytes are saved as a conflict copy beside the untouched
// local file, and nothing is uploaded until a person decides.
func (r *syncRun) conflict(rel string, remote *store.PathEntry, local *syncLocal) error {
	base := r.state.Entries[rel]
	if base.Conflict != nil && base.Conflict.RemoteFileID == remote.FileID && base.Conflict.LocalSHA256 == local.SHA256 {
		r.report.Conflicts = append(r.report.Conflicts, *base.Conflict)
		return nil
	}
	tmp, change, err := r.fetch(rel, remote)
	if err != nil {
		return err
	}
	defer os.Remove(tmp)
	if change.SHA256 == local.SHA256 {
		// Both sides already hold the same bytes: agree on them.
		r.state.Entries[rel] = syncBase{FileID: change.FileID, Revision: change.Revision, SHA256: change.SHA256, Size: local.Size, Local: local.Stamp}
		r.report.Resolved = append(r.report.Resolved, change)
		return r.save()
	}
	copyRel := conflictCopyName(rel, change.Revision)
	if err = os.Link(tmp, r.localPath(copyRel)); err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	if err = syncDir(filepath.Dir(r.localPath(copyRel))); err != nil {
		return err
	}
	c := syncConflict{RemoteFileID: change.FileID, RemoteRevision: change.Revision, LocalSHA256: local.SHA256, Copy: copyRel}
	base.Conflict = &c
	if base.SHA256 == "" {
		// No agreed version yet; remember only the conflict.
		base.Size = -1
	}
	r.state.Entries[rel] = base
	r.report.Conflicts = append(r.report.Conflicts, c)
	return r.save()
}

func (r *syncRun) keepLocal(remote map[string]*store.PathEntry, local map[string]*syncLocal) error {
	rel := r.o.KeepLocal
	base, known := r.state.Entries[rel]
	if !known || base.Conflict == nil || local[rel] == nil || remote[rel] == nil {
		return errors.New("--keep-local names no recorded conflict with both files present")
	}
	if remote[rel].FileID != base.Conflict.RemoteFileID || local[rel].SHA256 != base.Conflict.LocalSHA256 {
		return errors.New("--keep-local: a side changed after the conflict was recorded; run sync again and review the new conflict")
	}
	revision := remote[rel].Revision
	if err := r.upload(rel, local[rel], &revision); err != nil {
		return err
	}
	// The resolved file is now the agreed base on both sides, so the main
	// pass sees it as unchanged instead of forgetting it.
	if now, ok := r.state.Entries[rel]; ok && now.Conflict == nil && now.SHA256 == local[rel].SHA256 {
		remote[rel] = &store.PathEntry{Path: r.remotePath(rel), Kind: "file", FileID: now.FileID, Revision: now.Revision, Size: now.Size}
	}
	return nil
}

// approveDeletions checks every approved deletion against this run's view
// before anything moves: each must still be exactly the pending deletion a
// report showed, one side gone and the other holding the agreed version.
// Otherwise the run stops and changes nothing, like a clerk who will not
// shred a file whose folder label no longer matches the signed request.
func (r *syncRun) approveDeletions(remote map[string]*store.PathEntry, local map[string]*syncLocal, clash map[string]bool) error {
	for _, side := range []struct {
		flag    string
		paths   []string
		pending func(rel string, base syncBase) bool
	}{
		{"delete-remote", r.o.DeleteRemote, func(rel string, base syncBase) bool {
			return local[rel] == nil && remote[rel] != nil && remote[rel].FileID == base.FileID
		}},
		{"delete-local", r.o.DeleteLocal, func(rel string, base syncBase) bool {
			return remote[rel] == nil && local[rel] != nil && local[rel].SHA256 == base.SHA256
		}},
	} {
		for _, rel := range side.paths {
			base, known := r.state.Entries[rel]
			if r.approved[rel] != "" || !known || base.Conflict != nil || base.SHA256 == "" || clash[rel] || !side.pending(rel, base) {
				return fmt.Errorf("--%s %s: not a pending deletion in this run; run sync without it and review the report", side.flag, rel)
			}
			r.approved[rel] = strings.TrimPrefix(side.flag, "delete-")
		}
	}
	return nil
}

// deleteRemote removes the remote copy of a file deleted here, only at the
// exact revision and file this run listed and the state agreed on: if it
// changed meanwhile the server refuses, and nothing is lost.
func (r *syncRun) deleteRemote(rel string, remote *store.PathEntry, base syncBase) error {
	revision := remote.Revision
	target := r.remotePath(rel)
	body, err := json.Marshal(store.PathCommand{Operation: "remove", Path: target, ExpectedRevision: &revision, FileID: base.FileID})
	if err != nil {
		return err
	}
	key := "sync-delete-" + secure.Digest([]byte(r.o.Tenant + "|" + r.o.Partner + "|" + target + "|" + strconv.FormatInt(revision, 10) + "|" + base.FileID))[:40]
	resp, err := r.request("POST", "/namespace/commands", nil, strings.NewReader(string(body)), map[string]string{"Content-Type": "application/json", "Idempotency-Key": key})
	if err != nil {
		return err
	}
	var result store.PathResult
	err = decodeJSON(resp, 1<<20, &result)
	var refused *syncRefusal
	if errors.As(err, &refused) {
		switch refused.Code {
		case "revision_conflict", "not_found":
			r.report.Skipped = append(r.report.Skipped, syncSkip{Path: rel, Reason: "remote_changed_during_sync"})
			return nil
		case "permission_denied":
			r.report.Skipped = append(r.report.Skipped, syncSkip{Path: rel, Reason: "permission_denied"})
			return nil
		}
	}
	if err != nil {
		return err
	}
	if result.Entry.Path != target {
		return errors.New("server removed a different path")
	}
	delete(r.state.Entries, rel)
	r.report.DeletedRemote = append(r.report.DeletedRemote, rel)
	return r.save()
}

// deleteLocal removes the local copy of a file deleted remotely, only if it
// still holds the agreed bytes at that moment.
func (r *syncRun) deleteLocal(rel string, base syncBase) error {
	p := r.localPath(rel)
	sum, _, err := hashLocal(p)
	if err != nil || sum != base.SHA256 {
		r.report.Skipped = append(r.report.Skipped, syncSkip{Path: rel, Reason: "local_changed_during_sync"})
		return nil
	}
	if err = os.Remove(p); err != nil {
		return err
	}
	if err = syncDir(filepath.Dir(p)); err != nil {
		return err
	}
	delete(r.state.Entries, rel)
	r.report.DeletedLocal = append(r.report.DeletedLocal, rel)
	return r.save()
}

// conflictCopyName puts the remote revision in the name, before the
// extension so the copy still opens in the same program.
func conflictCopyName(rel string, revision int64) string {
	dir, name := path.Split(rel)
	ext := path.Ext(name)
	if ext == name {
		ext = ""
	}
	return dir + strings.TrimSuffix(name, ext) + " (freightctl r" + strconv.FormatInt(revision, 10) + ")" + ext
}

// Conflict copies stay on this computer: uploading them would only copy a
// remote revision back to the server under another name.
var conflictCopy = regexp.MustCompile(` \(freightctl r[1-9][0-9]{0,18}\)(\.[^/]*)?$`)

func (r *syncRun) localPath(rel string) string {
	return filepath.Join(r.o.Local, filepath.FromSlash(strings.TrimPrefix(rel, "/")))
}
func (r *syncRun) remotePath(rel string) string {
	if r.o.Remote == "/" {
		return rel
	}
	return r.o.Remote + rel
}

func (r *syncRun) request(method, route string, query url.Values, body io.Reader, headers map[string]string) (*http.Response, error) {
	u := r.o.Base + "/v1/tenants/" + r.o.Tenant + "/partners/" + r.o.Partner + route
	if len(query) > 0 {
		u += "?" + query.Encode()
	}
	req, err := http.NewRequestWithContext(r.ctx, method, u, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", r.bearer)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	return r.client.Do(req)
}

type syncRefusal struct {
	Status int
	Code   string
}

func (e *syncRefusal) Error() string {
	return fmt.Sprintf("server refused with %d %s", e.Status, e.Code)
}

func refusal(resp *http.Response) error {
	var body struct {
		Error string `json:"error"`
	}
	_ = json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&body)
	return &syncRefusal{Status: resp.StatusCode, Code: body.Error}
}

func decodeJSON(resp *http.Response, limit int64, out any) error {
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return refusal(resp)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, limit)).Decode(out)
}

func (r *syncRun) listRemote() (map[string]*store.PathEntry, error) {
	out := map[string]*store.PathEntry{}
	type folder struct {
		path  string
		depth int
	}
	queue := []folder{{r.o.Remote, 0}}
	count := 0
	for len(queue) > 0 {
		dir := queue[0]
		queue = queue[1:]
		after := ""
		for {
			q := url.Values{"path": {dir.path}, "limit": {strconv.Itoa(syncPageLimit)}}
			if after != "" {
				q.Set("after", after)
			}
			resp, err := r.request("GET", "/namespace/entries", q, nil, nil)
			if err != nil {
				return nil, err
			}
			var page struct {
				Entries []store.PathEntry `json:"entries"`
				Next    string            `json:"next"`
			}
			if err = decodeJSON(resp, 4<<20, &page); err != nil {
				return nil, err
			}
			for i := range page.Entries {
				e := page.Entries[i]
				if count++; count > syncMaxEntries {
					return nil, errors.New("remote folder exceeds 10000 entries")
				}
				if e.Deleted {
					continue
				}
				rel := strings.TrimPrefix(e.Path, strings.TrimSuffix(r.o.Remote, "/"))
				if !strings.HasPrefix(rel, "/") || strings.HasPrefix(path.Base(rel), syncReserved) {
					r.report.Skipped = append(r.report.Skipped, syncSkip{Path: e.Path, Reason: "reserved_or_outside_folder"})
					continue
				}
				switch e.Kind {
				case "dir":
					r.dirs[e.Path] = true
					if dir.depth+1 > syncMaxDepth {
						return nil, errors.New("remote folder is nested deeper than 32 levels")
					}
					queue = append(queue, folder{e.Path, dir.depth + 1})
				case "file":
					out[rel] = &e
				default:
					r.report.Skipped = append(r.report.Skipped, syncSkip{Path: rel, Reason: "not_a_regular_file"})
				}
			}
			if page.Next == "" {
				break
			}
			after = page.Next
		}
	}
	return out, nil
}

func (r *syncRun) walkLocal() (map[string]*syncLocal, error) {
	out := map[string]*syncLocal{}
	count := 0
	err := filepath.WalkDir(r.o.Local, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if p == r.o.Local {
			return nil
		}
		relOS, err := filepath.Rel(r.o.Local, p)
		if err != nil {
			return err
		}
		rel := "/" + filepath.ToSlash(relOS)
		if strings.HasPrefix(d.Name(), syncReserved) || strings.HasPrefix(d.Name(), syncPartPrefix) || p == r.o.State {
			if d.IsDir() {
				return fs.SkipDir
			}
			if strings.HasPrefix(d.Name(), syncPartPrefix) && d.Type().IsRegular() {
				r.leftovers = append(r.leftovers, p)
			}
			return nil
		}
		if count++; count > syncMaxEntries {
			return errors.New("local folder exceeds 10000 entries")
		}
		if strings.Count(rel, "/") > syncMaxDepth {
			return errors.New("local folder is nested deeper than 32 levels")
		}
		// The server stores names in Unicode NFC with portable rules. A name
		// it would store differently could never match back, so skip it.
		if c, err := vpath.Canonical(rel); err != nil || c != rel {
			r.report.Skipped = append(r.report.Skipped, syncSkip{Path: rel, Reason: "name_not_portable"})
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			return nil
		}
		if conflictCopy.MatchString(d.Name()) {
			return nil
		}
		if !d.Type().IsRegular() {
			r.report.Skipped = append(r.report.Skipped, syncSkip{Path: rel, Reason: "not_a_regular_file"})
			return nil
		}
		local, err := r.readLocal(rel, p)
		if err != nil {
			return err
		}
		if local.Size > syncMaxFile {
			r.report.Skipped = append(r.report.Skipped, syncSkip{Path: rel, Reason: "larger_than_10_gib"})
			return nil
		}
		out[rel] = local
		return nil
	})
	return out, err
}

// readLocal says what one local file holds. A file that still carries the
// stamp of its agreed version is not read; any other file is read and
// hashed. A file that did not change while it was read is stamped, and if
// it holds the agreed bytes the stamp is kept for later runs.
func (r *syncRun) readLocal(rel, p string) (*syncLocal, error) {
	before, stamped := statStamp(p)
	if stamped && before.Size > syncMaxFile {
		return &syncLocal{Size: before.Size}, nil
	}
	base, known := r.state.Entries[rel]
	if stamped && !r.o.Rehash && known && base.SHA256 != "" && base.Size == before.Size && base.Local.holds(before) {
		return &syncLocal{Size: base.Size, SHA256: base.SHA256, Stamp: base.Local}, nil
	}
	at := time.Now().UnixNano()
	sum, size, err := hashLocal(p)
	if err != nil {
		return nil, err
	}
	r.report.Hashed++
	local := &syncLocal{Size: size, SHA256: sum}
	if after, ok := statStamp(p); stamped && ok && after == before && size == before.Size {
		after.At = at
		local.Stamp = &after
		if known && sum == base.SHA256 && size == base.Size && (base.Local == nil || *base.Local != after) {
			base.Local = &after
			r.state.Entries[rel] = base
			r.sealed = true
		}
	}
	return local, nil
}

func hashLocal(p string) (string, int64, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := secure.NewDigest()
	n, err := io.Copy(h, io.LimitReader(f, syncMaxFile+1))
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

// fetch downloads one remote revision into a private temporary file beside
// its destination and checks size, SHA-256 and revision identity before
// anything uses it.
func (r *syncRun) fetch(rel string, remote *store.PathEntry) (string, syncChange, error) {
	dest := r.localPath(rel)
	if err := os.MkdirAll(filepath.Dir(dest), 0o700); err != nil {
		return "", syncChange{}, err
	}
	if remote.Size > syncPiece {
		return r.fetchPieces(rel, dest, remote)
	}
	resp, err := r.request("GET", "/namespace/file", url.Values{"path": {r.remotePath(rel)}}, nil, nil)
	if err != nil {
		return "", syncChange{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return "", syncChange{}, refusal(resp)
	}
	want := resp.Header.Get("X-Content-SHA256")
	if resp.Header.Get("X-File-Revision-ID") != remote.FileID || len(want) != 64 {
		return "", syncChange{}, errors.New("remote file changed while listing; run sync again")
	}
	tmp := filepath.Join(filepath.Dir(dest), ".freightctl-part-"+secure.NewID())
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return "", syncChange{}, err
	}
	h := secure.NewDigest()
	n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(resp.Body, remote.Size+1))
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil && (n != remote.Size || hex.EncodeToString(h.Sum(nil)) != want) {
		err = errors.New("downloaded bytes do not match the server's size and SHA-256")
	}
	if err != nil {
		os.Remove(tmp)
		return "", syncChange{}, err
	}
	return tmp, syncChange{Path: rel, FileID: remote.FileID, Revision: remote.Revision, SHA256: want}, nil
}

// fetchPieces reads a revision larger than one piece by ranged requests for
// that exact revision, into a hidden partial file named after the path and
// revision, with a journal of the pieces already on disk. A stopped run's
// next run continues the same partial file; a partial file or journal that
// describes other bytes is discarded and fetched again. The finished file
// is used only after the SHA-256 of the whole matches the server's.
func (r *syncRun) fetchPieces(rel, dest string, remote *store.PathEntry) (string, syncChange, error) {
	name := syncPartPrefix + secure.Digest([]byte(rel + "\x00" + remote.FileID))[:40]
	r.partials[name] = true
	out := filepath.Join(filepath.Dir(dest), name)
	discard := func() {
		os.Remove(out + accel.PartialSuffix)
		os.Remove(out + accel.JournalSuffix)
	}
	// A finished file left by a run stopped just before placing it is
	// fetched again rather than trusted unchecked.
	if err := os.Remove(out); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return "", syncChange{}, err
	}
	receive := func(resume bool) (*accel.ReceiveResult, error) {
		return accel.Receive(r.ctx, accel.ReceiveOptions{Base: r.o.Base, Tenant: r.o.Tenant, Partner: r.o.Partner, Token: r.token, CAPEM: r.caPEM,
			FileID: remote.FileID, Out: out, Resume: resume, SegmentSize: syncPiece, MaxLanes: accel.MaxLanes})
	}
	_, err := os.Lstat(out + accel.JournalSuffix)
	resume := err == nil
	if !resume {
		discard()
	}
	res, err := receive(resume)
	if err != nil && resume && res.Stage == "resume" && r.ctx.Err() == nil {
		discard()
		res, err = receive(false)
	}
	if err != nil {
		if r.ctx.Err() != nil {
			return "", syncChange{}, err
		}
		return "", syncChange{}, pieceRefusal(res.Stage, res.Refusal, err)
	}
	if res.Size != remote.Size || res.FileID != remote.FileID {
		os.Remove(out)
		return "", syncChange{}, errors.New("remote file changed while listing; run sync again")
	}
	return out, syncChange{Path: rel, FileID: remote.FileID, Revision: remote.Revision, SHA256: res.SHA256}, nil
}

// download places a remote revision locally. A new file is linked so an
// existing local file is never replaced; a replacement happens only if the
// local file still holds the agreed base bytes at that moment.
func (r *syncRun) download(rel string, remote *store.PathEntry, expectLocal string, replace bool) error {
	tmp, change, err := r.fetch(rel, remote)
	if err != nil {
		return err
	}
	defer os.Remove(tmp)
	dest := r.localPath(rel)
	if replace {
		sum, _, err := hashLocal(dest)
		if err != nil || sum != expectLocal {
			r.report.Skipped = append(r.report.Skipped, syncSkip{Path: rel, Reason: "local_changed_during_sync"})
			return nil
		}
		err = os.Rename(tmp, dest)
		if err != nil {
			return err
		}
	} else if err = os.Link(tmp, dest); errors.Is(err, fs.ErrExist) {
		r.report.Skipped = append(r.report.Skipped, syncSkip{Path: rel, Reason: "local_appeared_during_sync"})
		return nil
	} else if err != nil {
		return err
	}
	if err = syncDir(filepath.Dir(dest)); err != nil {
		return err
	}
	r.state.Entries[rel] = syncBase{FileID: change.FileID, Revision: change.Revision, SHA256: change.SHA256, Size: remote.Size}
	r.report.Downloaded = append(r.report.Downloaded, change)
	return r.save()
}

// sendWhole sends a file of at most one piece in a single request. It
// returns the accepted file's ID, or the reason the file was skipped.
func (r *syncRun) sendWhole(rel, target string, local *syncLocal, expected *int64, prior string) (string, string, error) {
	f, err := os.Open(r.localPath(rel))
	if err != nil {
		return "", "", err
	}
	defer f.Close()
	headers := map[string]string{"Content-Type": "application/octet-stream", "X-File-Size": strconv.FormatInt(local.Size, 10), "X-Content-SHA256": local.SHA256}
	if expected != nil {
		headers["If-Match-Revision"] = prior
	}
	// The same file over the same remote state reuses its key, so a retry
	// after a lost response replays the original acceptance.
	headers["Idempotency-Key"] = "sync-" + secure.Digest([]byte(r.o.Tenant + "|" + r.o.Partner + "|" + target + "|" + prior + "|" + local.SHA256))[:40]
	req, err := http.NewRequestWithContext(r.ctx, "PUT", r.o.Base+"/v1/tenants/"+r.o.Tenant+"/partners/"+r.o.Partner+"/namespace/file?"+url.Values{"path": {target}}.Encode(), io.LimitReader(f, local.Size))
	if err != nil {
		return "", "", err
	}
	req.ContentLength = local.Size
	req.Header.Set("Authorization", r.bearer)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := r.client.Do(req)
	if err != nil {
		return "", "", err
	}
	var accepted struct {
		File struct {
			ID     string `json:"id"`
			SHA256 string `json:"sha256"`
		} `json:"file"`
	}
	err = decodeJSON(resp, 1<<20, &accepted)
	var refused *syncRefusal
	if errors.As(err, &refused) {
		if reason := uploadSkip(refused.Code); reason != "" {
			return "", reason, nil
		}
	}
	if err != nil {
		return "", "", err
	}
	if accepted.File.SHA256 != local.SHA256 || !store.ValidID(accepted.File.ID) {
		return "", "", errors.New("server acceptance names different bytes")
	}
	return accepted.File.ID, "", nil
}

// uploadSkip names the report reason for an upload the server refused for
// this file alone, or "" when the refusal should stop the run.
func uploadSkip(code string) string {
	switch code {
	case "path_exists", "revision_conflict":
		return "remote_changed_during_sync"
	case "integrity_mismatch", "invalid_upload_contract", "local_file_changed", "acceptance_mismatch":
		return "local_changed_during_upload"
	case "permission_denied":
		return "permission_denied"
	}
	return ""
}

// pieceRefusal turns a piece transfer's refusal code back into the server
// refusal it stands for, so a watcher still stops on a refused credential.
func pieceRefusal(stage, code string, err error) error {
	switch code {
	case "unauthorized":
		return &syncRefusal{Status: http.StatusUnauthorized, Code: code}
	case "permission_denied":
		return &syncRefusal{Status: http.StatusForbidden, Code: code}
	}
	return fmt.Errorf("large file transfer stopped at %s (%s): %w", stage, code, err)
}

// sendPieces sends a file larger than one piece through a segmented upload
// ticket: one request per piece, each re-sent on a fresh connection if it
// is cut, and the server accepts the file only when the whole of it has
// the SHA-256 sync hashed. The ticket is recorded in the state before any
// piece moves, so a stopped run's next run sends only the pieces the
// server lacks. A ticket that no longer describes the file and its remote
// base is stopped first.
func (r *syncRun) sendPieces(rel, target string, local *syncLocal, expected *int64, prior string) (string, string, error) {
	r.tickets[rel] = true
	f, err := os.Open(r.localPath(rel))
	if err != nil {
		return "", "", err
	}
	defer f.Close()
	forget := func() error {
		u, ok := r.state.Uploads[rel]
		if !ok {
			return nil
		}
		if err := r.abortUpload(u.UploadID); err != nil {
			return err
		}
		delete(r.state.Uploads, rel)
		return r.save()
	}
	resume := ""
	if u, ok := r.state.Uploads[rel]; ok && u.SHA256 == local.SHA256 && u.Prior == prior {
		resume = u.UploadID
	} else if err = forget(); err != nil {
		return "", "", err
	}
	send := func(resume string) (*accel.Result, error) {
		o := accel.Options{Base: r.o.Base, Tenant: r.o.Tenant, Partner: r.o.Partner, Token: r.token, CAPEM: r.caPEM, File: f, Size: local.Size, SHA256: local.SHA256,
			SegmentSize: syncPiece, MaxLanes: accel.MaxLanes, Resume: resume,
			OnSession: func(id string) error {
				r.state.Uploads[rel] = syncUpload{UploadID: id, SHA256: local.SHA256, Prior: prior}
				return r.save()
			}}
		if resume == "" {
			o.Path, o.ExpectedRevision = target, expected
		}
		return accel.Send(r.ctx, o)
	}
	res, err := send(resume)
	if err != nil && resume != "" && res.Stage == "resume" && res.Refusal != "connection" && r.ctx.Err() == nil {
		// The recorded ticket was stopped, is gone or describes other
		// pieces: start a fresh one.
		if err = forget(); err != nil {
			return "", "", err
		}
		res, err = send("")
	}
	if err == nil {
		delete(r.state.Uploads, rel)
		return res.FileID, "", r.save()
	}
	if r.ctx.Err() != nil {
		// Stopped: the ticket stays recorded for the next run.
		return "", "", err
	}
	reason := uploadSkip(res.Refusal)
	if res.Stage == "create" && res.Refusal == "invalid_upload_contract" {
		// Sync's own request is well formed, so creating the ticket is
		// refused only for a file larger than the server stores.
		reason = "larger_than_server_limit"
	}
	if reason == "" {
		return "", "", pieceRefusal(res.Stage, res.Refusal, err)
	}
	// The server refused this ticket for good: stop it.
	if err = forget(); err != nil {
		return "", "", err
	}
	return "", reason, nil
}

func (r *syncRun) ensureRemoteDir(dir string) error {
	if r.dirs[dir] {
		return nil
	}
	if parent := path.Dir(dir); parent != dir {
		if err := r.ensureRemoteDir(parent); err != nil {
			return err
		}
	}
	mode := uint32(0o750)
	body, _ := json.Marshal(store.PathCommand{Operation: "mkdir", Path: dir, Mode: &mode})
	resp, err := r.request("POST", "/namespace/commands", nil, strings.NewReader(string(body)), map[string]string{"Content-Type": "application/json", "Idempotency-Key": "sync-mkdir-" + secure.Digest([]byte(r.o.Tenant + r.o.Partner + dir))[:40]})
	if err != nil {
		return err
	}
	var ignored map[string]any
	err = decodeJSON(resp, 1<<20, &ignored)
	var refused *syncRefusal
	if errors.As(err, &refused) && refused.Code == "path_exists" {
		err = nil
	}
	if err == nil {
		r.dirs[dir] = true
	}
	return err
}

// upload sends a local file. With no expected revision it is create-only:
// the server refuses if a file appeared there meanwhile. With one, it
// replaces exactly that remote revision or nothing.
func (r *syncRun) upload(rel string, local *syncLocal, expected *int64) error {
	target := r.remotePath(rel)
	if err := r.ensureRemoteDir(path.Dir(target)); err != nil {
		return err
	}
	prior := "new"
	if expected != nil {
		prior = strconv.FormatInt(*expected, 10)
	}
	send := r.sendWhole
	if local.Size > syncPiece {
		send = r.sendPieces
	}
	fileID, skip, err := send(rel, target, local, expected, prior)
	if err != nil {
		return err
	}
	if skip != "" {
		r.report.Skipped = append(r.report.Skipped, syncSkip{Path: rel, Reason: skip})
		return nil
	}
	// Read back the path: its revision is the new base, and it must name the
	// file the server just accepted.
	resp, err := r.request("GET", "/namespace/stat", url.Values{"path": {target}}, nil, nil)
	if err != nil {
		return err
	}
	var entry store.PathEntry
	if err = decodeJSON(resp, 1<<20, &entry); err != nil {
		return err
	}
	if entry.FileID != fileID {
		r.report.Skipped = append(r.report.Skipped, syncSkip{Path: rel, Reason: "remote_changed_during_sync"})
		return nil
	}
	change := syncChange{Path: rel, FileID: entry.FileID, Revision: entry.Revision, SHA256: local.SHA256}
	r.state.Entries[rel] = syncBase{FileID: entry.FileID, Revision: entry.Revision, SHA256: local.SHA256, Size: local.Size, Local: local.Stamp}
	if expected != nil && r.o.KeepLocal == rel {
		r.report.Resolved = append(r.report.Resolved, change)
	} else {
		r.report.Uploaded = append(r.report.Uploaded, change)
	}
	return r.save()
}

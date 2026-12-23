package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/durablefs"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/ctlplne/freightctl/internal/vpath"
)

// Agent jobs (docs/agents.md). The server names a local folder only by the
// name the agent host's operator gave it with --folder; the agent opens it
// as an os.Root, so no job can reach outside it.

const agentSentFolder = ".freightctl-sent"

// errJobTransient means the job stopped for a reason a later attempt may
// not meet (server unreachable, storage full): it is not reported, its
// lease lapses and it is leased again with a higher fence.
var errJobTransient = errors.New("transient job failure")

// agentFolders is the operator's --folder name=path list.
type agentFolders map[string]string

func (f agentFolders) String() string { return "" }
func (f agentFolders) Set(value string) error {
	name, dir, ok := strings.Cut(value, "=")
	if !ok || !agentFolderName(name) || !filepath.IsAbs(dir) || f[name] != "" {
		return errors.New("--folder takes name=absolute-path; names are lowercase letters, digits and dashes, used once")
	}
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() {
		return fmt.Errorf("--folder %s: %s is not a directory", name, dir)
	}
	f[name] = filepath.Clean(dir)
	return nil
}

func agentFolderName(name string) bool {
	if name == "" || len(name) > 32 || name[0] == '-' {
		return false
	}
	for _, c := range name {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
			return false
		}
	}
	return true
}

// send makes one authenticated request with the current credential. If it
// is refused (401), the agent may have just been rotated: promote the
// proposed credential if the server accepts it, and send once more.
func (a *agentRun) send(ctx context.Context, build func() (*http.Request, error)) (*http.Response, error) {
	for attempt := 0; ; attempt++ {
		req, err := build()
		if err != nil {
			return nil, err
		}
		credential, err := secure.ReadSecret(a.path(agentCredName), 64)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Authorization", "Bearer "+string(credential.Bytes))
		credential.Close()
		resp, err := a.client.http.Do(req.WithContext(ctx))
		if err != nil || resp.StatusCode != http.StatusUnauthorized || attempt > 0 {
			return resp, err
		}
		resp.Body.Close()
		// Promote the proposed credential if the server now accepts it (or
		// the heartbeat just did), then send once more with whatever the
		// credential file holds.
		a.credentials.Lock()
		_, err = a.promote(ctx)
		a.credentials.Unlock()
		if err != nil {
			return nil, err
		}
	}
}

func (a *agentRun) jobCall(ctx context.Context, method, route string, in, out any) (int, error) {
	var body []byte
	if in != nil {
		var err error
		if body, err = json.Marshal(in); err != nil {
			return 0, err
		}
	}
	resp, err := a.send(ctx, func() (*http.Request, error) {
		req, err := http.NewRequest(method, a.client.prefix+route, strings.NewReader(string(body)))
		if err == nil && in != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		return req, err
	})
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 128<<10))
	if err != nil {
		return resp.StatusCode, err
	}
	if resp.StatusCode/100 != 2 {
		return resp.StatusCode, fmt.Errorf("server answered %d %s", resp.StatusCode, refusalCode(data))
	}
	if out != nil && json.Unmarshal(data, out) != nil {
		return resp.StatusCode, errors.New("server answer is not the expected JSON")
	}
	return resp.StatusCode, nil
}

func refusalCode(data []byte) string {
	var refusal struct {
		Error string `json:"error"`
	}
	_ = json.Unmarshal(data, &refusal)
	return refusal.Error
}

// startJobs leases jobs while the agent has room.
func (a *agentRun) startJobs(ctx context.Context, maxJobs int) {
	for int(a.running.Load()) < maxJobs && ctx.Err() == nil {
		var leased struct {
			Job *store.AgentJob `json:"job"`
		}
		if _, err := a.jobCall(ctx, http.MethodPost, "/agent-jobs/lease", nil, &leased); err != nil {
			if ctx.Err() == nil {
				a.log.Warn("job lease failed", "error", err.Error())
			}
			return
		}
		if leased.Job == nil {
			return
		}
		a.running.Add(1)
		a.jobs.Add(1)
		go a.runJob(ctx, *leased.Job)
	}
}

func (a *agentRun) runJob(parent context.Context, job store.AgentJob) {
	defer func() {
		a.running.Add(-1)
		a.jobs.Done()
		select {
		case a.wake <- struct{}{}:
		default:
		}
	}()
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	log := a.log.With("job_id", job.ID, "kind", job.Kind, "fence", job.Fence, "attempt", job.Attempt)
	log.Info("job started")
	// Renew the lease at a third of its length; a lost lease stops the job.
	renewed := make(chan struct{})
	go func() {
		defer close(renewed)
		every := time.Duration(job.LeaseSeconds) * time.Second / 3
		for {
			select {
			case <-ctx.Done():
				return
			case <-time.After(every):
			}
			status, err := a.jobCall(ctx, http.MethodPost, "/agent-jobs/"+job.ID+"/renew", map[string]int64{"fence": job.Fence}, nil)
			if status == http.StatusConflict || status == http.StatusNotFound {
				log.Warn("job lease lost; stopping", "error", err.Error())
				cancel()
				return
			}
			if err != nil && ctx.Err() == nil {
				log.Warn("job lease renewal failed; will retry", "error", err.Error())
			}
		}
	}()
	report, err := a.execute(ctx, job)
	cancel()
	<-renewed
	if err != nil {
		log.Warn("job stopped without a report; it will be leased again", "error", err.Error())
		return
	}
	report.Fence = job.Fence
	for try := 0; try < 5 && parent.Err() == nil; try++ {
		var done store.AgentJob
		status, err := a.jobCall(parent, http.MethodPost, "/agent-jobs/"+job.ID+"/complete", report, &done)
		switch {
		case err == nil:
			log.Info("job finished", "state", done.State, "files", len(report.Files), "error", report.Error)
			return
		case status == http.StatusConflict:
			log.Warn("job report refused: the lease was lost", "error", err.Error())
			return
		case status/100 == 4:
			log.Error("job report refused", "error", err.Error())
			return
		}
		log.Warn("job report failed; retrying", "error", err.Error())
		select {
		case <-parent.Done():
		case <-time.After(time.Duration(1<<try) * time.Second):
		}
	}
}

// execute runs one job and returns its report, or an error when the job
// should be retried later instead of reported.
func (a *agentRun) execute(ctx context.Context, job store.AgentJob) (store.AgentJobReport, error) {
	report := store.AgentJobReport{Files: []store.AgentJobFile{}}
	var err error
	if job.Kind == "update" {
		err = a.update(ctx, job, &report)
	} else {
		dir, ok := a.folders[job.Folder]
		if !ok {
			report.Error = "folder_not_allowed: this agent host has no folder named " + job.Folder
			return report, nil
		}
		root, openErr := os.OpenRoot(dir)
		if openErr != nil {
			report.Error = agentErrorText(fmt.Errorf("folder_unavailable: %w", openErr))
			return report, nil
		}
		defer root.Close()
		if job.Kind == "collect" {
			err = a.collect(ctx, job, root, &report)
		} else if job.Kind == "deliver" {
			err = a.deliver(ctx, job, root, &report)
		} else {
			err = fmt.Errorf("job_kind_unknown: this agent release cannot run %q jobs", job.Kind)
		}
	}
	if errors.Is(err, errJobTransient) {
		return report, err
	}
	if ctx.Err() != nil {
		return report, fmt.Errorf("%w: %v", errJobTransient, ctx.Err())
	}
	if err != nil {
		report.Error = agentErrorText(err)
	}
	return report, nil
}

// collect uploads each regular file in the folder (oldest name first, up
// to max_files) under the job's remote folder, then moves it into
// .freightctl-sent. The upload key is derived from the agent, folder,
// remote folder, name and content, so a crash before the move replays the
// same upload instead of storing a second copy.
func (a *agentRun) collect(ctx context.Context, job store.AgentJob, root *os.Root, report *store.AgentJobReport) error {
	entries, err := fs.ReadDir(root.FS(), ".")
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if len(report.Files) >= job.MaxFiles || ctx.Err() != nil {
			break
		}
		name := entry.Name()
		if strings.HasPrefix(name, ".") || !entry.Type().IsRegular() {
			continue
		}
		file, err := a.collectOne(ctx, job, root, name)
		if err != nil {
			return err
		}
		report.Files = append(report.Files, file)
	}
	return ctx.Err()
}

func (a *agentRun) collectOne(ctx context.Context, job store.AgentJob, root *os.Root, name string) (store.AgentJobFile, error) {
	result := store.AgentJobFile{Name: name}
	f, err := root.Open(name)
	if err != nil {
		return result, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return result, fmt.Errorf("%s is not a regular file", name)
	}
	h := secure.NewDigest()
	n, err := io.Copy(h, f)
	if err != nil {
		return result, err
	}
	result.Size, result.SHA256 = n, fmt.Sprintf("%x", h.Sum(nil))
	remote, err := vpath.Canonical(path.Join(job.RemotePath, name))
	if err != nil || len(name) > 255 {
		result.Outcome = "refused"
		return result, nil
	}
	key := "agent:" + secure.Digest([]byte(a.client.config.AgentID+"\x00"+job.Folder+"\x00"+job.RemotePath+"\x00"+name+"\x00"+result.SHA256))
	resp, err := a.send(ctx, func() (*http.Request, error) {
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			return nil, err
		}
		req, err := http.NewRequest(http.MethodPut, a.client.prefix+"/namespace/file?path="+url.QueryEscape(remote), io.NopCloser(io.LimitReader(f, result.Size)))
		if err != nil {
			return nil, err
		}
		req.ContentLength = result.Size
		req.Header.Set("Content-Type", "application/octet-stream")
		req.Header.Set("X-File-Size", strconv.FormatInt(result.Size, 10))
		req.Header.Set("X-Content-SHA256", result.SHA256)
		req.Header.Set("Idempotency-Key", key)
		return req, nil
	})
	if err != nil {
		return result, fmt.Errorf("%w: %v", errJobTransient, err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	code := refusalCode(data)
	switch {
	case resp.StatusCode == http.StatusCreated || resp.StatusCode == http.StatusOK:
		var stored struct {
			File store.File `json:"file"`
		}
		if json.Unmarshal(data, &stored) != nil || stored.File.SHA256 != result.SHA256 {
			return result, errors.New("upload answer does not name the uploaded content")
		}
		result.FileID, result.Outcome = stored.File.ID, map[bool]string{true: "stored", false: "replayed"}[resp.StatusCode == http.StatusCreated]
		f.Close()
		return result, moveSent(root, name, result.SHA256)
	case code == "path_exists" || code == "revision_conflict" || code == "idempotency_conflict":
		// Another file already has this name (uploads never overwrite).
		result.Outcome = "conflict"
	case code == "integrity_mismatch":
		result.Outcome = "changed"
	case code == "invalid_upload_contract" || code == "invalid_virtual_path":
		result.Outcome = "refused"
	case resp.StatusCode/100 == 5:
		// Unavailable, storage full or reopened: try again later.
		return result, fmt.Errorf("%w: upload of %s answered %d %s", errJobTransient, name, resp.StatusCode, code)
	default:
		return result, fmt.Errorf("server refused the upload of %s: %d %s", name, resp.StatusCode, code)
	}
	return result, nil
}

// moveSent moves a stored file out of the folder so the next run does not
// send it again. A same-named file sent earlier keeps its place: this one
// gets its content digest appended, and an identical one is just removed.
func moveSent(root *os.Root, name, digest string) error {
	if err := root.Mkdir(agentSentFolder, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	for _, target := range []string{name, name + "." + digest[:12]} {
		if _, err := root.Lstat(agentSentFolder + "/" + target); errors.Is(err, fs.ErrNotExist) {
			if err = root.Rename(name, agentSentFolder+"/"+target); err != nil {
				return err
			}
			return syncRoot(root, agentSentFolder, ".")
		}
	}
	if err := root.Remove(name); err != nil {
		return err
	}
	return syncRoot(root, ".")
}

func syncRoot(root *os.Root, dirs ...string) error {
	for _, dir := range dirs {
		d, err := root.Open(dir)
		if err != nil {
			return err
		}
		err = durablefs.SyncDirectory(d)
		d.Close()
		if err != nil {
			return err
		}
	}
	return nil
}

// deliver downloads the job's remote file into the folder: written to a
// private temporary file, checked against the server's size and SHA-256,
// synced, then linked under its name only if that name is absent. Bytes
// already there are left alone: identical is reported as such, different
// as a conflict.
func (a *agentRun) deliver(ctx context.Context, job store.AgentJob, root *os.Root, report *store.AgentJobReport) error {
	name := path.Base(job.RemotePath)
	if strings.HasPrefix(name, ".") || strings.ContainsAny(name, `\:`) || len(name) > 255 {
		return fmt.Errorf("the remote name %q is not a safe local file name", name)
	}
	resp, err := a.send(ctx, func() (*http.Request, error) {
		return http.NewRequest(http.MethodGet, a.client.prefix+"/namespace/file?path="+url.QueryEscape(job.RemotePath), nil)
	})
	if err != nil {
		return fmt.Errorf("%w: %v", errJobTransient, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		data, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<10))
		err = fmt.Errorf("download answered %d %s", resp.StatusCode, refusalCode(data))
		if resp.StatusCode/100 == 5 {
			err = fmt.Errorf("%w: %v", errJobTransient, err)
		}
		return err
	}
	digest := resp.Header.Get("X-Content-SHA256")
	if resp.ContentLength < 0 || resp.ContentLength > a.maxFile || len(digest) != 64 {
		return fmt.Errorf("download of %d bytes is over this agent's --max-file-bytes or carries no digest", resp.ContentLength)
	}
	file := store.AgentJobFile{Name: name, Size: resp.ContentLength, SHA256: digest}
	temp := ".freightctl-tmp-" + secure.NewID()
	f, err := root.OpenFile(temp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer root.Remove(temp)
	h := secure.NewDigest()
	n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(resp.Body, file.Size+1))
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return fmt.Errorf("%w: %v", errJobTransient, err)
	}
	if n != file.Size || fmt.Sprintf("%x", h.Sum(nil)) != digest {
		return fmt.Errorf("%w: downloaded bytes do not match the server's size and SHA-256", errJobTransient)
	}
	switch err = root.Link(temp, name); {
	case err == nil:
		file.Outcome = "written"
		if err = syncRoot(root, "."); err != nil {
			return err
		}
	case errors.Is(err, fs.ErrExist):
		same, err := sameContent(root, name, digest)
		if err != nil {
			return err
		}
		file.Outcome = map[bool]string{true: "identical", false: "conflict"}[same]
	default:
		return err
	}
	report.Files = append(report.Files, file)
	return nil
}

func sameContent(root *os.Root, name, digest string) (bool, error) {
	f, err := root.Open(name)
	if err != nil {
		return false, err
	}
	defer f.Close()
	h := secure.NewDigest()
	if _, err = io.Copy(h, f); err != nil {
		return false, err
	}
	return fmt.Sprintf("%x", h.Sum(nil)) == digest, nil
}

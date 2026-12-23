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
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/durablefs"
	"github.com/ctlplne/freightctl/internal/protectedfs"
	"github.com/ctlplne/freightctl/internal/store"
)

// Remote agents (docs/agents.md). Managers use the agent-* commands below
// against PostgreSQL like the other account commands. The agent host uses
// agent-enroll once and then agent, both over HTTPS only: an agent host
// never has database access.

var errAgentInput = errors.New("invalid agent command; see docs/agents.md")

// errAgentRefused means neither the current nor the proposed credential is
// accepted: the agent was revoked or rotated to a credential it never held.
var errAgentRefused = errors.New("the server refused this agent's credentials: it was revoked or rotated elsewhere; ask a manager, then enroll again with a new code")

// agentEnrollmentFile is what agent-enrollment-create writes for the agent
// host's operator. The code works once and only until expires_at.
type agentEnrollmentFile struct {
	Schema       int       `json:"schema"`
	Tenant       string    `json:"tenant_id"`
	Partner      string    `json:"partner_id"`
	EnrollmentID string    `json:"enrollment_id"`
	AgentID      string    `json:"agent_id"`
	Code         string    `json:"code"`
	ExpiresAt    time.Time `json:"expires_at"`
}

// agentConfig is the agent's own state file (agent.json in --state-dir).
type agentConfig struct {
	Schema  int    `json:"schema"`
	Server  string `json:"server"`
	Tenant  string `json:"tenant_id"`
	Partner string `json:"partner_id"`
	AgentID string `json:"agent_id"`
	Label   string `json:"label"`
}

const (
	agentConfigName = "agent.json"
	agentCAName     = "ca.pem"
	agentCredName   = "credential"
	agentNextName   = "credential.next"
)

func runAgentAdmin(ctx context.Context, command string, o shareCLI, agentID string, limit int, stdout io.Writer) error {
	if !store.ValidID(o.Tenant) || !store.ValidID(o.Partner) {
		return errAgentInput
	}
	token, err := secure.ReadSecret(o.Token, 64)
	if err != nil {
		return err
	}
	if len(token.Bytes) != 64 {
		token.Close()
		return store.ErrUnauthorized
	}
	scope := store.Scope{Tenant: o.Tenant, Partner: o.Partner, TokenHash: secure.Digest(token.Bytes)}
	token.Close()
	var request store.AgentEnrollmentRequest
	var code *secure.Secret
	if command == "agent-enrollment-create" {
		if _, statErr := os.Lstat(o.Output); !os.IsNotExist(statErr) {
			return errors.New("agent enrollment output must be a new file")
		}
		if err = readPackageRequest(o.Input, 4<<10, &request); err != nil {
			return errAgentInput
		}
		// The code is staged in a protected file before the request, so a
		// retry after a lost answer sends the same code and is replayed.
		pending := o.Output + ".pending"
		if _, statErr := os.Lstat(pending); errors.Is(statErr, fs.ErrNotExist) {
			if code, _, err = secure.NewAccountCredential(); err != nil {
				return err
			}
			err = writePrivateFile(pending, code.Bytes)
		} else {
			code, err = secure.ReadSecret(pending, 64)
		}
		if err != nil {
			return err
		}
		defer code.Close()
		if len(code.Bytes) != 64 {
			return errors.New("the pending enrollment code file is damaged; remove it and use a new idempotency key")
		}
		request.CodeHash = secure.Digest(code.Bytes)
	}
	db, err := store.Open(ctx, o.DSN)
	if err != nil {
		return err
	}
	defer db.Pool.Close()
	var result any
	switch command {
	case "agent-enrollment-create":
		var issued *store.AgentEnrollmentResult
		if issued, err = db.CreateAgentEnrollment(ctx, scope, o.Key, request); err != nil {
			break
		}
		e := issued.Enrollment
		if err = writeArtifact(o.Output, agentEnrollmentFile{Schema: 1, Tenant: o.Tenant, Partner: o.Partner, EnrollmentID: e.ID, AgentID: e.AgentID, Code: string(code.Bytes), ExpiresAt: e.ExpiresAt}); err == nil {
			err = os.Remove(o.Output + ".pending")
			result = map[string]any{"enrollment": e, "replayed": issued.Replayed, "output": o.Output,
				"next_action": "Give the output file to the agent host's operator over a protected channel; run agent-enroll there before expires_at."}
		}
	case "agent-enrollment-withdraw":
		result, err = db.WithdrawAgentEnrollment(ctx, scope, o.Key, o.ID)
	case "agent-list":
		result, err = db.Agents(ctx, scope, o.ID, limit)
	case "agent-status":
		result, err = db.AgentStatus(ctx, scope, agentID)
	case "agent-rotate":
		// Rotate to exactly the credential the agent proposed in its latest
		// check-in, read now; the store refuses if it changed meanwhile.
		var a *store.Agent
		if a, err = db.AgentStatus(ctx, scope, agentID); err != nil {
			break
		}
		if a.Presence == nil || a.Presence.NextCredentialHash == "" {
			err = errors.New("the agent has not proposed a new credential yet; start it (freightctl agent) and retry after one check-in")
			break
		}
		result, err = db.RotateAgent(ctx, scope, o.Key, agentID, a.Presence.NextCredentialHash)
	case "agent-revoke":
		result, err = db.RevokeAgent(ctx, scope, o.Key, agentID)
	case "agent-job-create":
		var job store.AgentJobRequest
		if err = readPackageRequest(o.Input, 4<<10, &job); err != nil {
			err = errAgentInput
			break
		}
		result, err = db.CreateAgentJob(ctx, scope, o.Key, job)
	case "agent-job-list":
		result, err = db.AgentJobs(ctx, scope, agentID, o.ID, limit)
	case "agent-job-status":
		result, err = db.AgentJobStatus(ctx, scope, o.ID)
	case "agent-job-cancel":
		result, err = db.CancelAgentJob(ctx, scope, o.Key, o.ID)
	case "agent-schedule-create":
		var schedule store.AgentJobScheduleRequest
		if err = readPackageRequest(o.Input, 4<<10, &schedule); err != nil {
			err = errAgentInput
			break
		}
		result, err = db.CreateAgentJobSchedule(ctx, scope, o.Key, schedule)
	case "agent-schedule-list":
		result, err = db.AgentJobSchedules(ctx, scope, agentID, o.ID, limit)
	case "agent-schedule-status":
		result, err = db.AgentJobScheduleStatus(ctx, scope, o.ID)
	case "agent-schedule-pause", "agent-schedule-resume", "agent-schedule-cancel":
		result, err = db.ChangeAgentJobSchedule(ctx, scope, o.Key, o.ID, strings.TrimPrefix(command, "agent-schedule-"))
	default:
		err = errAgentInput
	}
	if err != nil {
		return err
	}
	return json.NewEncoder(stdout).Encode(result)
}

// agentClient talks to the server as the agent.
type agentClient struct {
	http   *http.Client
	config agentConfig
	prefix string
}

func newAgentClient(config agentConfig, caFile string) (*agentClient, error) {
	client, err := canaryClient(canaryOptions{Base: config.Server, Tenant: config.Tenant, Partner: config.Partner, CA: caFile, Size: 1, Timeout: time.Minute})
	if err != nil {
		return nil, err
	}
	client.Timeout = 30 * time.Second
	return &agentClient{http: client, config: config, prefix: config.Server + "/v1/tenants/" + config.Tenant + "/partners/" + config.Partner}, nil
}

// call sends one JSON request and decodes a 2xx answer into out. It
// returns the status, and for a refusal the server's error code.
func (c *agentClient) call(ctx context.Context, method, url string, bearer []byte, in, out any) (int, error) {
	var body io.Reader
	if in != nil {
		data, err := json.Marshal(in)
		if err != nil {
			return 0, err
		}
		body = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, url, body)
	if err != nil {
		return 0, err
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if bearer != nil {
		req.Header.Set("Authorization", "Bearer "+string(bearer))
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return resp.StatusCode, err
	}
	if resp.StatusCode/100 != 2 {
		var refusal struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(data, &refusal)
		return resp.StatusCode, fmt.Errorf("server answered %d %s", resp.StatusCode, refusal.Error)
	}
	if out != nil && json.Unmarshal(data, out) != nil {
		return resp.StatusCode, errors.New("server answer is not the expected JSON")
	}
	return resp.StatusCode, nil
}

func runAgentEnroll(args []string, stdout, stderr io.Writer) error {
	f := flag.NewFlagSet("agent-enroll", flag.ContinueOnError)
	f.SetOutput(stderr)
	server := f.String("server", "", "https origin of the freightctl listener")
	caFile := f.String("ca-file", "", "PEM CA bundle trusted for the listener, in addition to system roots; copied into the state directory")
	enrollment := f.String("enrollment-file", "", "protected file from agent-enrollment-create")
	stateDir := f.String("state-dir", "", "new private directory for the agent's credential and configuration")
	releaseKey := f.String("release-key-file", "", "Ed25519 public key (PEM) whose signed releases this agent installs; copied into the state directory")
	if err := f.Parse(args); err != nil {
		return err
	}
	if *server == "" || *enrollment == "" || *stateDir == "" || f.NArg() != 0 {
		return errors.New("agent-enroll needs --server, --enrollment-file and --state-dir")
	}
	raw, err := secure.ReadSecret(*enrollment, 4<<10)
	if err != nil {
		return err
	}
	var e agentEnrollmentFile
	d := json.NewDecoder(bytes.NewReader(raw.Bytes))
	d.DisallowUnknownFields()
	err = d.Decode(&e)
	raw.Close()
	if err != nil || e.Schema != 1 || !store.ValidID(e.Tenant) || !store.ValidID(e.Partner) || !store.ValidID(e.EnrollmentID) || len(e.Code) != 64 {
		return errors.New("enrollment file is not a schema 1 agent enrollment")
	}
	codeBytes := []byte(e.Code)
	e.Code = ""
	code := secure.ProtectBytes(codeBytes)
	defer code.Close()
	config := agentConfig{Schema: 1, Server: *server, Tenant: e.Tenant, Partner: e.Partner, AgentID: e.AgentID}
	if err = protectedfs.EnsureDirectory(*stateDir); err != nil {
		return errors.New("state directory must be private to this account (mode 0700)")
	}
	if _, err = os.Lstat(filepath.Join(*stateDir, agentConfigName)); err == nil {
		return errors.New("this state directory already holds an enrolled agent")
	}
	ca := ""
	if *caFile != "" {
		pem, err := os.ReadFile(*caFile)
		if err != nil {
			return err
		}
		ca = filepath.Join(*stateDir, agentCAName)
		if existing, err := os.ReadFile(ca); err == nil {
			if !bytes.Equal(existing, pem) {
				return errors.New("state directory holds a different CA bundle from an earlier attempt")
			}
		} else if err = writePrivateFile(ca, pem); err != nil {
			return err
		}
	}
	if *releaseKey != "" {
		pem, err := os.ReadFile(*releaseKey)
		if err != nil {
			return err
		}
		if _, err = secure.ParseAgentReleaseKey(pem); err != nil {
			return errors.New("--release-key-file must hold one PEM Ed25519 public key")
		}
		pinned := filepath.Join(*stateDir, agentReleaseKeyName)
		if existing, err := os.ReadFile(pinned); err == nil {
			if !bytes.Equal(existing, pem) {
				return errors.New("state directory holds a different release key from an earlier attempt")
			}
		} else if err = writePrivateFile(pinned, pem); err != nil {
			return err
		}
	}
	client, err := newAgentClient(config, ca)
	if err != nil {
		return err
	}
	config.Server = client.config.Server
	// The credential is made here and never leaves this host; a retry after
	// a lost answer reuses it, so the server replays the same claim.
	credentialPath := filepath.Join(*stateDir, agentCredName)
	if _, err = os.Lstat(credentialPath); errors.Is(err, fs.ErrNotExist) {
		if err = secure.WriteToken(credentialPath); err != nil {
			return err
		}
	}
	credential, err := secure.ReadSecret(credentialPath, 64)
	if err != nil {
		return err
	}
	digest := secure.Digest(credential.Bytes)
	credential.Close()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	var agent store.Agent
	url := config.Server + "/v1/shared/" + e.Tenant + "/" + e.Partner + "/agent-enrollments/" + e.EnrollmentID + "/claim"
	if _, err = client.call(ctx, http.MethodPost, url, nil, map[string]string{"code": string(code.Bytes), "credential_sha256": digest}, &agent); err != nil {
		return err
	}
	if agent.ID != e.AgentID {
		return errors.New("server enrolled a different agent than the enrollment file names")
	}
	config.Label = agent.Label
	// Release 0: a private copy of this program behind `current`, so a
	// service manager can always start <state-dir>/current.
	if err = seedAgentRelease(*stateDir); err != nil {
		return err
	}
	if err = writeArtifact(filepath.Join(*stateDir, agentConfigName), config); err != nil {
		return err
	}
	return json.NewEncoder(stdout).Encode(map[string]any{"agent": agent, "state_dir": *stateDir,
		"next_action": "Delete the enrollment file; it cannot be used again. Start the agent with: " + filepath.Join(*stateDir, agentCurrentName) + " agent --state-dir " + *stateDir + " (or write a service unit with freightctl agent-service)"})
}

func writePrivateFile(path string, data []byte) error {
	f, err := protectedfs.CreateExclusive(path)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err = f.Write(data); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	return f.Close()
}

// agentRun is one running agent process.
type agentRun struct {
	client      *agentClient
	dir         string
	interval    time.Duration
	started     time.Time
	lastErr     string
	log         *slog.Logger
	folders     agentFolders
	maxFile     int64
	credentials sync.Mutex     // one promotion at a time
	running     atomic.Int32   // jobs in progress
	jobs        sync.WaitGroup // their goroutines
	wake        chan struct{}  // a job finished: lease more
	restart     atomic.Bool    // a new release is installed: finish and exit 75
	// startRelease is the installed release when this process started.
	startRelease int64
}

func runAgent(args []string, stdout, stderr io.Writer) error {
	f := flag.NewFlagSet("agent", flag.ContinueOnError)
	f.SetOutput(stderr)
	stateDir := f.String("state-dir", "", "state directory made by agent-enroll")
	interval := f.Duration("interval", 30*time.Second, "check-in interval, 5s to 5m")
	once := f.Bool("once", false, "check in once, run the jobs leased then, and exit")
	folders := agentFolders{}
	f.Var(folders, "folder", "name=absolute-path of a local folder jobs may use; repeat for each folder")
	maxFile := f.Int64("max-file-bytes", 1<<30, "largest file a deliver job writes")
	if err := f.Parse(args); err != nil {
		return err
	}
	if *stateDir == "" || f.NArg() != 0 || *interval < 5*time.Second || *interval > 5*time.Minute || *interval%time.Second != 0 {
		return errors.New("agent needs --state-dir and an --interval of whole seconds from 5s to 5m")
	}
	dir, err := os.Open(*stateDir)
	if err != nil {
		return err
	}
	err = protectedfs.ValidateDirectory(dir)
	dir.Close()
	if err != nil {
		return errors.New("state directory must be private to this account (mode 0700)")
	}
	raw, err := os.ReadFile(filepath.Join(*stateDir, agentConfigName))
	if err != nil {
		return errors.New("state directory holds no enrolled agent; run agent-enroll first")
	}
	var config agentConfig
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&config) != nil || config.Schema != 1 || !store.ValidID(config.AgentID) {
		return errors.New("agent.json is not a schema 1 agent configuration")
	}
	ca := filepath.Join(*stateDir, agentCAName)
	if _, err = os.Lstat(ca); err != nil {
		ca = ""
	}
	client, err := newAgentClient(config, ca)
	if err != nil {
		return err
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if *maxFile < 1 {
		return errors.New("--max-file-bytes must be positive")
	}
	installed, err := readInstalled(*stateDir)
	if err != nil {
		return err
	}
	a := &agentRun{client: client, dir: *stateDir, interval: *interval, started: time.Now().UTC(), log: slog.New(slog.NewJSONHandler(stderr, nil)),
		folders: folders, maxFile: *maxFile, wake: make(chan struct{}, 1), startRelease: installed.Release}
	names := make([]string, 0, len(folders))
	for name := range folders {
		names = append(names, name)
	}
	slices.Sort(names)
	a.log.Info("agent started", "agent_id", config.AgentID, "server", config.Server, "interval_seconds", int(interval.Seconds()), "folders", names,
		"version", agentBuildVersion(), "release", installed.Release)
	// Stopping cancels running jobs; their leases lapse and they run again.
	jobs, stopJobs := context.WithCancel(ctx)
	defer func() { stopJobs(); a.jobs.Wait() }()
	for {
		if a.restart.Load() {
			// Let running jobs finish and report (the update job's own report
			// included), then hand over to the new release.
			a.log.Info("agent restarting into the installed release", "agent_id", config.AgentID, "running_jobs", a.running.Load())
			a.jobs.Wait()
			return errAgentRestart
		}
		agent, err := a.checkIn(ctx)
		switch {
		case errors.Is(err, errAgentRefused):
			a.log.Error("agent stopped", "agent_id", config.AgentID, "reason", err.Error())
			return err
		case err != nil && ctx.Err() == nil:
			a.lastErr = agentErrorText(err)
			a.log.Warn("check-in failed; will retry", "error", err.Error())
		case err == nil:
			a.lastErr = ""
			a.startJobs(jobs, agent.MaxJobs)
			if *once {
				a.jobs.Wait()
				if a.restart.Load() {
					return errAgentRestart
				}
				return json.NewEncoder(stdout).Encode(agent)
			}
		}
		select {
		case <-ctx.Done():
			a.log.Info("agent stopping", "agent_id", config.AgentID, "running_jobs", a.running.Load())
			return nil
		case <-a.wake:
		case <-time.After(a.interval):
		}
	}
}

func (a *agentRun) path(name string) string { return filepath.Join(a.dir, name) }

// proposal returns the digest of the next credential, making that
// credential first if there is none.
func (a *agentRun) proposal() (string, error) {
	next := a.path(agentNextName)
	if _, err := os.Lstat(next); errors.Is(err, fs.ErrNotExist) {
		if err = secure.WriteToken(next); err != nil {
			return "", err
		}
	}
	secret, err := secure.ReadSecret(next, 64)
	if err != nil {
		return "", err
	}
	defer secret.Close()
	return secure.Digest(secret.Bytes), nil
}

func (a *agentRun) checkIn(ctx context.Context) (*store.Agent, error) {
	for attempt := 0; attempt < 2; attempt++ {
		next, err := a.proposal()
		if err != nil {
			return nil, err
		}
		current, err := secure.ReadSecret(a.path(agentCredName), 64)
		if err != nil {
			return nil, err
		}
		report := store.AgentReport{Version: agentBuildVersion(), Platform: agentPlatform(), IntervalSeconds: int(a.interval.Seconds()),
			RunningJobs: int(a.running.Load()), NextCredentialHash: next, LastError: a.lastErr, StartedAt: a.started}
		var agent store.Agent
		status, err := a.client.call(ctx, http.MethodPost, a.client.prefix+"/agents/heartbeat", current.Bytes, report, &agent)
		current.Close()
		if status != http.StatusUnauthorized {
			return &agent, err
		}
		// The current credential is refused. If a manager rotated this
		// agent to its proposal, the proposed credential works: promote it
		// and check in again with a fresh proposal.
		a.credentials.Lock()
		promoted, err := a.promote(ctx)
		a.credentials.Unlock()
		if err != nil || !promoted {
			if err == nil {
				err = errAgentRefused
			}
			return nil, err
		}
		a.log.Info("credential rotated", "agent_id", a.client.config.AgentID)
	}
	return nil, errAgentRefused
}

func (a *agentRun) promote(ctx context.Context) (bool, error) {
	next, err := secure.ReadSecret(a.path(agentNextName), 64)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	status, err := a.client.call(ctx, http.MethodGet, a.client.prefix+"/agents/self", next.Bytes, nil, nil)
	next.Close()
	if status == http.StatusUnauthorized {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	// rename replaces the old credential in one step; a crash before it
	// leaves both files, and the next start promotes again.
	if err = os.Rename(a.path(agentNextName), a.path(agentCredName)); err != nil {
		return false, err
	}
	dir, err := os.Open(a.dir)
	if err == nil {
		err = durablefs.SyncDirectory(dir)
		dir.Close()
	}
	return true, err
}

// agentErrorText fits an error into a check-in report: control characters
// become spaces and the text is cut to 256 bytes on a character boundary.
func agentErrorText(err error) string {
	text := strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, strings.ToValidUTF8(err.Error(), "?"))
	for len(text) > 256 {
		_, size := utf8.DecodeLastRuneInString(text)
		text = text[:len(text)-size]
	}
	return text
}

func agentBuildVersion() string {
	if agentVersion != "" {
		return agentVersion
	}
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, s := range info.Settings {
			if s.Key == "vcs.revision" && len(s.Value) >= 12 {
				return s.Value[:12]
			}
		}
	}
	return "dev"
}

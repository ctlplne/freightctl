//go:build integration && (linux || darwin)

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/calendar"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/delivery"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/ctlplne/freightctl/internal/workflow"
)

// lines is what a running process has said so far.
type lines struct {
	sync.Mutex
	b bytes.Buffer
}

func (l *lines) Write(p []byte) (int, error) {
	l.Lock()
	defer l.Unlock()
	return l.b.Write(p)
}

func (l *lines) String() string {
	l.Lock()
	defer l.Unlock()
	return l.b.String()
}

// Somebody makes an account and starts one worker, with the commands of
// docs/worker.md, and forgets about both. A schedule that is activated afterwards
// sends its file when its time comes, an approved file goes out at once, and the
// worker stops when it is asked to.
func TestTheWorkerCommandDoesEverythingThatIsDue(t *testing.T) {
	adminRef, runtimeRef := os.Getenv("FREIGHTCTL_TEST_ADMIN_FILE"), os.Getenv("FREIGHTCTL_TEST_RUNTIME_FILE")
	if adminRef == "" || runtimeRef == "" {
		t.Fatal("real PostgreSQL references are required")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Minute)
	defer cancel()
	dir := privateCLIDirectory(t)
	in := cleanExitInstallation(t, ctx, adminRef, runtimeRef, dir, "everything")
	key := filepath.Join(dir, "client")
	stockReceiverCommand(t, ctx, "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key)
	receiver := startStockSFTPReceiver(t, ctx, key+".pub")

	guide, err := os.ReadFile("../../docs/worker.md")
	if err != nil {
		t.Fatal(err)
	}
	policy := string(guide)
	policy = policy[strings.Index(policy, `"policy":`)+len(`"policy":`):]
	policy = policy[:strings.Index(policy, "}")+1]
	token, request := filepath.Join(dir, "worker.token"), filepath.Join(dir, "worker.json")
	if err = os.WriteFile(request, []byte(`{"operation":"create","account_id":"`+secure.NewID()+`","expected_revision":0,"policy":`+policy+`}`), 0o600); err != nil {
		t.Fatal(err)
	}
	flags := []string{"--dsn-file", in.runtimeDSN, "--storage", in.storage, "--tenant", in.scope.Tenant, "--partner", in.scope.Partner, "--token-file"}
	mine, workers := append(slices.Clone(flags), in.token), append(slices.Clone(flags), token)
	if err = run([]string{"token", "--token-file", token}); err != nil {
		t.Fatal(err)
	}
	if err = run(append([]string{"account-create"}, append(mine, "--new-token-file", token, "--request-file", request, "--idempotency-key", "worker")...)); err != nil {
		t.Fatal("account-create", err)
	}
	var out bytes.Buffer
	if err = runWorker(append(workers, "--once"), &out, io.Discard); err != nil || out.Len() != 0 {
		t.Fatal("nothing is due, and the worker says", out.String(), err)
	}
	for name, args := range map[string][]string{"no account": flags[:8], "a pause of nothing": append(workers, "--poll", "0s"), "a word": append(workers, "now"), "nine collections at once": append(workers, "--fetches", "9"), "eleven files at once": append(workers, "--at-once", "11")} {
		if err = runWorker(args, io.Discard, io.Discard); err == nil {
			t.Error("accepted:", name)
		}
	}

	binary := filepath.Join(dir, "freightctl")
	build := exec.CommandContext(ctx, "sh", "scripts/go.sh", "build", "-o", binary, "./cmd/freightctl")
	build.Dir = filepath.Join("..", "..")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	var said lines
	process := exec.CommandContext(ctx, binary, append([]string{"worker", "--poll", "1s"}, workers...)...)
	process.Stdout, process.Stderr = &said, io.Discard
	if err = process.Start(); err != nil {
		t.Fatal(err)
	}

	// All of this happens after the worker has started.
	content := []byte("account;amount\n0001;10.00\n")
	file, _, err := in.custody.Accept(ctx, in.scope, "source", int64(len(content)), secure.Digest(content), bytes.NewReader(content))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []store.PathCommand{{Operation: "mkdir", Path: "/nightly"}, {Operation: "publish", Path: "/nightly/settlement.csv", FileID: file.ID}} {
		if _, err = in.custody.PathCommand(ctx, in.scope, c.Operation, c); err != nil {
			t.Fatal(c.Operation, err)
		}
	}
	service := &workflow.Service{Custody: in.custody}
	registered, err := service.RegisterConnection(ctx, in.scope, "connection", workflow.ConnectionRequest{Address: receiver.address, User: receiver.user, Directory: receiver.inbox, HostPublicFile: receiver.hostPublic, KeyFile: key, KeyPublicFile: key + ".pub"})
	var connection workflow.ConnectionView
	if err != nil || json.Unmarshal(registered.Resource, &connection) != nil {
		t.Fatal(err)
	}
	drafted, err := service.Draft(ctx, in.scope, "draft", workflow.DraftRequest{Definition: workflow.Definition{Schema: 1, Name: "nightly", Steps: []workflow.Step{{ID: "send", Kind: "sftp.deliver",
		Connection: workflow.Reference{ID: connection.ID, Version: 1, Hash: connection.Hash}, Filename: "nightly.csv"}}}})
	var cfg store.Configuration
	if err != nil || json.Unmarshal(drafted.Resource, &cfg) != nil {
		t.Fatal(err)
	}
	if _, err = service.Decide(ctx, in.scope, cfg.ID, 1, "approve", "approve", workflow.Decision{Hash: cfg.Hash, Revision: 1}); err != nil {
		t.Fatal(err)
	}
	identity, err := in.db.Identity(ctx, in.scope)
	if err != nil {
		t.Fatal(err)
	}
	due := time.Now().UTC().Truncate(time.Second).Add(5 * time.Second)
	selection := workflow.ScheduleSelection{Name: "Nightly settlement", Workflow: workflow.Reference{ID: cfg.ID, Version: 1, Hash: cfg.Hash},
		Source: workflow.ScheduleSourceSelection{Directory: "/nightly", Pattern: "*.csv"},
		Calendar: calendar.Selection{Zone: "UTC", Start: due, End: due.Add(time.Minute), Times: []string{due.Format("15:04:05")},
			Weekdays: []int{0, 1, 2, 3, 4, 5, 6}, Holidays: []string{}, Gap: "skip", Fold: "both"},
		Missed: "all", CatchUp: 4, MaxActive: 4, MaxFiles: 2, Deadline: 600, Grace: 1, ExpectedAuthority: identity.AuthorityRevision}
	preview, err := service.PreviewSchedule(ctx, in.scope, selection)
	if err != nil {
		t.Fatal(err)
	}
	drafted, err = service.DraftSchedule(ctx, in.scope, "schedule", workflow.ScheduleDraftRequest{Selection: selection, Hash: preview.Hash})
	var schedule workflow.ScheduleResource
	if err != nil || json.Unmarshal(drafted.Resource, &schedule) != nil {
		t.Fatal(err)
	}
	if _, err = service.ControlSchedule(ctx, in.scope, schedule.Schedule.ID, 1, "activate", "activate", workflow.Decision{Hash: schedule.Schedule.Hash, Revision: schedule.Schedule.Revision}); err != nil {
		t.Fatal(err)
	}
	engine := &delivery.Service{Custody: &custody.Service{DB: in.db, Disk: in.custody.Disk, MaxFile: in.custody.MaxFile, MaxStored: in.custody.MaxStored}}
	made, err := engine.Create(ctx, in.scope, "single", delivery.Request{FileID: file.ID, Address: receiver.address, User: receiver.user, Directory: receiver.inbox, Filename: "single.csv",
		HostPublicFile: receiver.hostPublic, KeyFile: key, KeyPublicFile: key + ".pub"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = engine.Command(ctx, in.scope, made.Delivery.ID, "approve-single", "approve", made.Delivery.DefinitionHash, made.Delivery.Revision); err != nil {
		t.Fatal(err)
	}

	// Both arrive, and the worker says of both whose they were.
	for deadline := time.Now().Add(2 * time.Minute); ; time.Sleep(100 * time.Millisecond) {
		if text := said.String(); strings.Count(text, `"state":"succeeded"`) == 2 && strings.Contains(text, `"schedule_id":"`+schedule.Schedule.ID+`"`) && strings.Contains(text, made.Delivery.ID) {
			break
		} else if time.Now().After(deadline) {
			t.Fatal("the worker says", text)
		}
	}
	entries, err := os.ReadDir(receiver.inbox)
	if err != nil {
		t.Fatal(err)
	}
	names := []string{}
	for _, e := range entries {
		if data, err := os.ReadFile(filepath.Join(receiver.inbox, e.Name())); err != nil || !bytes.Equal(data, content) {
			t.Fatal("the partner holds something else", e.Name(), err)
		}
		names = append(names, e.Name()[strings.LastIndex(e.Name(), "-")+1:])
	}
	if slices.Sort(names); !slices.Equal(names, []string{"nightly.csv", "single.csv"}) {
		t.Fatal("the partner holds", names)
	}
	if err = process.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	if err = process.Wait(); err != nil {
		t.Fatal("the worker's end", err)
	}
	// If its own account ends, so does the worker, and says so to whoever started it.
	process = exec.CommandContext(ctx, binary, append([]string{"worker", "--poll", "1s"}, workers...)...)
	if err = process.Start(); err != nil {
		t.Fatal(err)
	}
	var account store.AccountCommand
	if data, err := os.ReadFile(request); err != nil || json.Unmarshal(data, &account) != nil {
		t.Fatal(err)
	}
	if _, err = in.db.ChangeAccount(ctx, in.scope, "worker-leaves", store.AccountCommand{Operation: "revoke", ID: account.ID, ExpectedRevision: 1}); err != nil {
		t.Fatal(err)
	}
	if err = process.Wait(); err == nil {
		t.Fatal("the worker goes on without an account")
	}
	for _, line := range strings.Split(strings.TrimSpace(said.String()), "\n") {
		if !json.Valid([]byte(line)) || !strings.Contains(line, `"account_id":"`+identity.Actor+`"`) || strings.Contains(line, key) || strings.Contains(line, receiver.inbox) {
			t.Error("a line of the worker:", line)
		}
	}
}

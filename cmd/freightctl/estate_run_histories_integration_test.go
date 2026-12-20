//go:build integration

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/portability"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/ctlplne/freightctl/internal/workflow"
)

// qualifyEstateRunHistories runs estate-run-histories-export in the middle
// of a real processing journey whose run has finished: the archive holds
// the run's history as one page (workflow-run-histories/<run>-v1.json),
// byte for byte what workflow-run-history-export writes for the same
// selection, listed in order by stock tar and verified by estate-verify;
// a limit of one page makes each archive hold one run and name the next;
// estate-restore keeps every page as evidence; limits outside 1 to 5000
// are refused.
func qualifyEstateRunHistories(t *testing.T, ctx context.Context, scope store.Scope, live workflow.RunView, command func(string, ...string) ([]byte, error),
	requestFile func(any) string, runtimeRef, token, storage string) {
	t.Helper()
	dir := privateCLIDirectory(t)
	export := func(name string, extra ...string) (string, estateReceiptsReceipt) {
		t.Helper()
		archive := filepath.Join(dir, name+".tar")
		raw, err := command("estate-run-histories-export", append([]string{"--output", archive}, extra...)...)
		var receipt estateReceiptsReceipt
		if err != nil || json.Unmarshal(raw, &receipt) != nil {
			t.Fatalf("estate-run-histories-export: %v %s", err, raw)
		}
		return archive, receipt
	}
	all, receipt := export("histories")
	member := "workflow-run-histories/" + live.Run.ID + "-v1.json"
	listing, err := exec.Command("tar", "-tf", all).Output()
	if err != nil {
		t.Fatal("stock tar", err)
	}
	names := strings.Fields(string(listing))
	if receipt.Members < 1 || receipt.Kinds["workflow_run_history"] != receipt.Members || receipt.Next != "" || len(names) != receipt.Members+1 || names[0] != "manifest.json" {
		t.Fatalf("the histories archive: %+v %s", receipt, listing)
	}
	found := false
	for _, name := range names[1:] {
		found = found || name == member
	}
	if !found {
		t.Fatalf("the run's history is not in the archive: %s", listing)
	}
	body, err := exec.Command("tar", "-xOf", all, member).Output()
	if err != nil {
		t.Fatal(err)
	}
	selection := workflow.RunHistorySelection{RunID: live.Run.ID, WorkflowHash: live.Run.WorkflowHash, ThroughRevision: live.Run.Revision, Limit: store.MaxWorkflowRunHistoryPage}
	page, single := readPortableRunHistoryCLI(t, selection, command, requestFile)
	if !bytes.Equal(body, single) || len(page.Transitions) != int(live.Run.Revision) || page.NextAfterRevision != nil {
		t.Fatalf("the archived history is not the run's own export (%d transitions)", len(page.Transitions))
	}
	if err = runEstateVerify([]string{"-input", all}, &bytes.Buffer{}, &bytes.Buffer{}); err != nil {
		t.Fatal("estate-verify", err)
	}
	// One page per archive: each archive holds one run and names the next
	// until the last.
	seen, after := 0, ""
	for i := 0; i < receipt.Members; i++ {
		extra := []string{"--histories-limit", "1"}
		if after != "" {
			extra = append(extra, "--run-after", after)
		}
		_, one := export("one-"+string(rune('a'+i)), extra...)
		seen += one.Members
		if one.Members != 1 || (i < receipt.Members-1) != (one.Next != "") {
			t.Fatalf("archive %d of one page: %+v", i+1, one)
		}
		after = one.Next
	}
	if seen != receipt.Members {
		t.Fatalf("one-page archives held %d pages, want %d", seen, receipt.Members)
	}
	// Restoring the archive keeps every page as evidence.
	var manifest portability.EstateManifest
	raw, err := exec.Command("tar", "-xOf", all, "manifest.json").Output()
	if err != nil || json.Unmarshal(raw, &manifest) != nil {
		t.Fatal("manifest", err)
	}
	bindings, err := json.Marshal(estateBindings{Schema: 1, Estate: receipt.SHA256, Members: map[string]map[string]json.RawMessage{}, References: map[string]workflow.Reference{}})
	if err != nil {
		t.Fatal(err)
	}
	bindingsFile := filepath.Join(dir, "bindings.json")
	if err = writePrivateFile(bindingsFile, bindings); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err = runEstateRestore([]string{"-tenant", scope.Tenant, "-partner", scope.Partner, "-token-file", token, "-dsn-file", runtimeRef, "-storage", storage,
		"-input", all, "-bindings-file", bindingsFile}, &out); err != nil {
		t.Fatalf("estate-restore of run histories: %v %s", err, out.Bytes())
	}
	var report estateRestoreReport
	if json.Unmarshal(out.Bytes(), &report) != nil || report.Counts["kept"] != len(manifest.Members) || len(report.Counts) != 1 {
		t.Fatalf("estate-restore report %s", out.Bytes())
	}
	for _, limit := range []string{"0", "5001"} {
		if _, err = command("estate-run-histories-export", "--output", filepath.Join(dir, "bad.tar"), "--histories-limit", limit); err == nil {
			t.Fatalf("--histories-limit %s accepted", limit)
		}
	}
}

// TestEstateRunHistoriesPageWholeRunsAcrossArchives starts three runs of an
// approved delivery workflow (nothing is sent: starting a run contacts no
// receiver) and pages their histories one run per archive with
// --histories-limit 1: each archive holds one whole run in run ID order and
// names the next run's predecessor until the last, which names none; a
// limit of three holds all three and names none.
func TestEstateRunHistoriesPageWholeRunsAcrossArchives(t *testing.T) {
	ctx := context.Background()
	adminRef, runtimeRef := os.Getenv("FREIGHTCTL_TEST_ADMIN_FILE"), os.Getenv("FREIGHTCTL_TEST_RUNTIME_FILE")
	if adminRef == "" || runtimeRef == "" {
		t.Fatal("real PostgreSQL references are required")
	}
	dir := privateCLIDirectory(t)
	token := filepath.Join(dir, "operator.token")
	if err := secure.WriteToken(token); err != nil {
		t.Fatal(err)
	}
	scope := store.Scope{Tenant: secure.NewID(), Partner: secure.NewID()}
	if err := store.Provision(ctx, adminRef, scope.Tenant, scope.Partner, token); err != nil {
		t.Fatal(err)
	}
	secret, err := secure.ReadSecret(token, 64)
	if err != nil {
		t.Fatal(err)
	}
	scope.TokenHash = secure.Digest(secret.Bytes)
	secret.Close()
	db, err := store.Open(ctx, runtimeRef)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Pool.Close()
	storage := filepath.Join(t.TempDir(), "custody")
	disk, err := custody.Open(storage)
	if err != nil {
		t.Fatal(err)
	}
	defer disk.Close()
	c := &custody.Service{DB: db, Disk: disk, MaxFile: 1 << 20, MaxStored: 16 << 20}
	flows := &workflow.Service{Custody: c}
	hostPub, key, keyPub := filepath.Join(dir, "host.pub"), filepath.Join(dir, "client"), filepath.Join(dir, "client.pub")
	if err = secure.GenerateSSHHostIdentity(filepath.Join(dir, "host"), hostPub); err != nil {
		t.Fatal(err)
	}
	if err = secure.GenerateSSHHostIdentity(key, keyPub); err != nil {
		t.Fatal(err)
	}
	registered, err := flows.RegisterConnection(ctx, scope, "histories-connection", workflow.ConnectionRequest{Address: "127.0.0.1:9", User: "receiver", Directory: "/inbox",
		HostPublicFile: hostPub, KeyFile: key, KeyPublicFile: keyPub})
	if err != nil {
		t.Fatal(err)
	}
	var connection workflow.ConnectionView
	if err = json.Unmarshal(registered.Resource, &connection); err != nil {
		t.Fatal(err)
	}
	drafted, err := flows.Draft(ctx, scope, "histories-draft", workflow.DraftRequest{Definition: workflow.Definition{Schema: 1, Name: "histories", Steps: []workflow.Step{{ID: "send",
		Kind: "sftp.deliver", Connection: workflow.Reference{ID: connection.ID, Version: connection.Version, Hash: connection.Hash}, Filename: "out.csv"}}}})
	if err != nil {
		t.Fatal(err)
	}
	var wf store.Configuration
	if err = json.Unmarshal(drafted.Resource, &wf); err != nil {
		t.Fatal(err)
	}
	approved, err := flows.Decide(ctx, scope, wf.ID, wf.Version, "histories-approve", "approve", workflow.Decision{Hash: wf.Hash, Revision: wf.Revision})
	if err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(approved.Resource, &wf); err != nil {
		t.Fatal(err)
	}
	data := []byte("a;b\n1;2\n")
	file, _, err := c.Accept(ctx, scope, "histories-source", int64(len(data)), secure.Digest(data), bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	ids := []string{}
	for i := 0; i < 3; i++ {
		r, err := flows.Run(ctx, scope, "histories-run-"+string(rune('a'+i)), workflow.RunRequest{Workflow: workflow.Reference{ID: wf.ID, Version: wf.Version, Hash: wf.Hash}, FileID: file.ID})
		if err != nil {
			t.Fatal(err)
		}
		var run store.WorkflowRun
		if err = json.Unmarshal(r.Resource, &run); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, run.ID)
	}
	slices.Sort(ids)
	export := func(name, after string, limit int) estateReceiptsReceipt {
		t.Helper()
		var out bytes.Buffer
		archive := filepath.Join(dir, name+".tar")
		if err := runEstateRunHistoriesExport(ctx, runtimeRef, token, scope.Tenant, scope.Partner, storage, archive, after, limit, &out); err != nil {
			t.Fatal("estate-run-histories-export", err)
		}
		var receipt estateReceiptsReceipt
		if err := json.Unmarshal(out.Bytes(), &receipt); err != nil {
			t.Fatal(err)
		}
		listing, err := exec.Command("tar", "-tf", archive).Output()
		if err != nil {
			t.Fatal("stock tar", err)
		}
		if names := strings.Fields(string(listing)); len(names) != receipt.Members+1 {
			t.Fatalf("%s lists %v for %+v", name, names, receipt)
		}
		return receipt
	}
	after := ""
	for i, id := range ids {
		one := export("page-"+string(rune('a'+i)), after, 1)
		want := id
		if i == len(ids)-1 {
			want = ""
		}
		if one.Members != 1 || one.Next != want {
			t.Fatalf("archive %d: %+v, want next %q", i+1, one, want)
		}
		after = one.Next
	}
	if all := export("all", "", 3); all.Members != 3 || all.Next != "" {
		t.Fatalf("all three: %+v", all)
	}
}

//go:build integration && sharebrowser && (linux || darwin)

package api

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/audit"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/ctlplne/freightctl/internal/workflow"
)

// TestWorkflowRunsNativeBrowser serves the embedded UI from the real HTTPS
// API on real PostgreSQL and drives it with a real sandboxed
// Chromium-family browser: an account that started two runs of an approved
// delivery workflow (nothing is sent: nothing listens at the receiver's
// address and no worker runs) opens Runs, finds both listed as waiting,
// and opens one run's timeline from its row. A third run was tried once and
// waits for its partner's server; the account makes it due now from its row.
func TestWorkflowRunsNativeBrowser(t *testing.T) {
	service, scope, adminToken, _ := browserAPI(t, 10*time.Minute)
	ctx, cancel := context.WithTimeout(t.Context(), 150*time.Second)
	defer cancel()
	private, err := os.MkdirTemp("../../.private", "freightctl-browser-runs-")
	if err != nil {
		t.Fatal(err)
	}
	if private, err = filepath.Abs(private); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if !t.Failed() {
			if err := os.RemoveAll(private); err != nil {
				t.Error(err)
			}
		}
	})
	certFile, keyFile := filepath.Join(private, "tls.crt"), filepath.Join(private, "tls.key")
	if err = secure.DevCertificate(certFile, keyFile); err != nil {
		t.Fatal(err)
	}
	_, tlsConfig, err := secure.NativeProofTLS(certFile, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(NewWithOptions(service, &audit.Service{DB: service.DB}, Options{BrowserSessionLifetime: 10 * time.Minute}))
	server.TLS = tlsConfig
	server.Config.ReadHeaderTimeout = 5 * time.Second
	server.StartTLS()
	defer server.Close()
	credential := filepath.Join(private, "admin.credential")
	if len(adminToken.Bytes) != 64 {
		t.Fatal("the fixture administrator's credential is not a 64-byte token")
	}
	if err = os.WriteFile(credential, adminToken.Bytes, 0o600); err != nil {
		t.Fatal(err)
	}

	// An approved one-step delivery workflow and two runs of it.
	host, hostPub := filepath.Join(private, "host"), filepath.Join(private, "host.pub")
	key, keyPub := filepath.Join(private, "key"), filepath.Join(private, "key.pub")
	for _, pair := range [][2]string{{host, hostPub}, {key, keyPub}} {
		if err = secure.GenerateSSHHostIdentity(pair[0], pair[1]); err != nil {
			t.Fatal(err)
		}
	}
	flows := &workflow.Service{Custody: service}
	registered, err := flows.RegisterConnection(ctx, scope, "browser-runs-connection", workflow.ConnectionRequest{Address: "127.0.0.1:9", User: "receiver", Directory: "/inbox",
		HostPublicFile: hostPub, KeyFile: key, KeyPublicFile: keyPub})
	if err != nil {
		t.Fatal(err)
	}
	var connection workflow.ConnectionView
	if err = json.Unmarshal(registered.Resource, &connection); err != nil {
		t.Fatal(err)
	}
	drafted, err := flows.Draft(ctx, scope, "browser-runs-draft", workflow.DraftRequest{Definition: workflow.Definition{Schema: 1, Name: "nightly settlement", Steps: []workflow.Step{{ID: "send",
		Kind: "sftp.deliver", Connection: workflow.Reference{ID: connection.ID, Version: connection.Version, Hash: connection.Hash}, Filename: "settlement.csv"}}}})
	if err != nil {
		t.Fatal(err)
	}
	var wf store.Configuration
	if err = json.Unmarshal(drafted.Resource, &wf); err != nil {
		t.Fatal(err)
	}
	approved, err := flows.Decide(ctx, scope, wf.ID, wf.Version, "browser-runs-approve", "approve", workflow.Decision{Hash: wf.Hash, Revision: wf.Revision})
	if err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(approved.Resource, &wf); err != nil {
		t.Fatal(err)
	}
	data := []byte("account;amount\n0001;10\n")
	file, _, err := service.Accept(ctx, scope, "browser-runs-source", int64(len(data)), secure.Digest(data), bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	runs := []string{}
	for _, k := range []string{"browser-runs-run-a", "browser-runs-run-b"} {
		r, err := flows.Run(ctx, scope, k, workflow.RunRequest{Workflow: workflow.Reference{ID: wf.ID, Version: wf.Version, Hash: wf.Hash}, FileID: file.ID})
		if err != nil {
			t.Fatal(err)
		}
		var run store.WorkflowRun
		if err = json.Unmarshal(r.Resource, &run); err != nil {
			t.Fatal(err)
		}
		runs = append(runs, run.ID)
	}
	slices.Sort(runs)
	// A third run was tried once at the address where nobody listens.
	third, err := flows.Run(ctx, scope, "browser-runs-run-c", workflow.RunRequest{Workflow: workflow.Reference{ID: wf.ID, Version: wf.Version, Hash: wf.Hash}, FileID: file.ID})
	var waiting store.WorkflowRun
	if err != nil || json.Unmarshal(third.Resource, &waiting) != nil {
		t.Fatal(err)
	}
	if _, err = flows.Work(ctx, scope, waiting.ID, "browser-runs-work"); err != nil {
		t.Fatal(err)
	}
	tried, err := flows.Status(ctx, scope, waiting.ID)
	if err != nil || tried.Steps[0].State != "retry" {
		t.Fatal(tried, err)
	}

	config, result := filepath.Join(private, "config.json"), filepath.Join(private, "result.json")
	wire, _ := json.Marshal(map[string]any{"origin": server.URL, "certificate_der": base64.StdEncoding.EncodeToString(server.Certificate().Raw),
		"tenant": scope.Tenant, "partner": scope.Partner, "credential": credential, "runs": runs, "waiting": waiting.ID, "result": result})
	if err = os.WriteFile(config, wire, 0o600); err != nil {
		t.Fatal(err)
	}
	log, err := os.OpenFile(filepath.Join(private, "browser.log"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	child := exec.CommandContext(ctx, "node", "../../scripts/runs-browser.mjs", config)
	child.Cancel = func() error { return child.Process.Signal(os.Interrupt) }
	child.WaitDelay = 5 * time.Second
	child.Stdout, child.Stderr = log, log
	runErr := child.Run()
	var observed struct {
		Phase    string `json:"phase"`
		Browser  string `json:"browser"`
		Node     string `json:"node"`
		Listed   bool   `json:"listed"`
		Filtered bool   `json:"filtered"`
		Timeline bool   `json:"timeline"`
		Canceled bool   `json:"cancelled"`
		Again    bool   `json:"tried_again"`
		Axe      int    `json:"accessibility"`
		External int    `json:"external_requests"`
	}
	raw, _ := os.ReadFile(result)
	if json.Unmarshal(raw, &observed) != nil || runErr != nil || observed.Phase != "complete" || !observed.Listed || !observed.Filtered || !observed.Timeline || !observed.Canceled || !observed.Again || observed.Axe != 4 || observed.External != 0 {
		t.Fatalf("native workflow runs proof failed at %q (%v), protected log %s", observed.Phase, runErr, filepath.Base(private))
	}
	// Nothing was sent: the first run was cancelled from its row and the
	// second is still waiting for a worker.
	for i, id := range runs {
		want := map[int]string{0: "cancelled", 1: "queued"}[i]
		view, err := flows.Status(ctx, scope, id)
		if err != nil || view.Run.State != want {
			t.Fatal("run", i, "should be", want, err, view)
		}
	}
	if v, err := flows.Status(ctx, scope, waiting.ID); err != nil || v.Steps[0].State != "retry" || v.Run.Revision != tried.Run.Revision+1 || v.Run.Reason != "retry_requested" {
		t.Fatal("the waiting run's step is not due now", err, v)
	}
	t.Logf("sandboxed %s, Node %s: the account found both of its runs listed as waiting, opened one run's timeline from its row and cancelled the other from its row after a review; %d axe checks",
		observed.Browser, observed.Node, observed.Axe)
}

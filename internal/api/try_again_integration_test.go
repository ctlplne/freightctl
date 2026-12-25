//go:build integration

package api

import (
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/audit"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/delivery"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/ctlplne/freightctl/internal/workflow"
)

// Over HTTPS a delivery says why it waits and until when, and "try again"
// makes it due, for a direct delivery and for the step of a run. Only who
// manages deliveries, or executes workflows, may say so. A repeat with the
// same key is the same request, and one that has nothing to do says so.
func TestTryAgainOverHTTPS(t *testing.T) {
	service, scope, admin, _ := browserAPI(t, 2*time.Minute)
	ctx := t.Context()
	server := httptest.NewTLSServer(New(service, &audit.Service{DB: service.DB}))
	t.Cleanup(server.Close)
	server.Client().Timeout = 10 * time.Second
	prefix := "/v1/tenants/" + scope.Tenant + "/partners/" + scope.Partner
	private := t.TempDir()
	host, hostPub := filepath.Join(private, "host"), filepath.Join(private, "host.pub")
	key, keyPub := filepath.Join(private, "key"), filepath.Join(private, "key.pub")
	for _, pair := range [][2]string{{host, hostPub}, {key, keyPub}} {
		if err := secure.GenerateSSHHostIdentity(pair[0], pair[1]); err != nil {
			t.Fatal(err)
		}
	}
	data := []byte("account;amount\n0001;10\n")
	file, _, err := service.Accept(ctx, scope, "again-source", int64(len(data)), secure.Digest(data), bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	limited := []byte(secure.Digest([]byte("again over https " + secure.NewID())))
	if _, err = service.DB.ChangeAccount(ctx, scope, "again-limited", store.AccountCommand{Operation: "create", ID: secure.NewID(), CredentialHash: secure.Digest(limited),
		Policy: &store.AccountPolicy{Label: "sender", Root: "/", Permissions: []string{"read", "deliver"}}}); err != nil {
		t.Fatal(err)
	}
	ask := func(method, path string, token []byte, key string, body any, want int) []byte {
		t.Helper()
		var raw []byte
		if body != nil {
			if raw, err = json.Marshal(body); err != nil {
				t.Fatal(err)
			}
		}
		headers := map[string]string{"Authorization": "Bearer " + string(token)}
		if key != "" {
			headers["Idempotency-Key"] = key
		}
		_, answer := exchangeAPIRequest(t, server, method, prefix+path, nil, headers, raw, want)
		return answer
	}
	refused := func(raw []byte, code string) {
		t.Helper()
		var e map[string]string
		if json.Unmarshal(raw, &e) != nil || e["error"] != code {
			t.Fatalf("refusal %s, want %s", raw, code)
		}
	}

	engine := &delivery.Service{Custody: service}
	made, err := engine.Create(ctx, scope, "again-create", delivery.Request{FileID: file.ID, Address: "127.0.0.1:9", User: "receiver", Directory: "/inbox", Filename: "again.csv", HostPublicFile: hostPub, KeyFile: key, KeyPublicFile: keyPub})
	if err != nil {
		t.Fatal(err)
	}
	queued, err := engine.Command(ctx, scope, made.Delivery.ID, "again-approve", "approve", made.Delivery.DefinitionHash, made.Delivery.Revision)
	if err != nil {
		t.Fatal(err)
	}
	d, path := queued.Delivery, "/outbound-deliveries/"+queued.Delivery.ID
	refused(ask("POST", path+"/retry", admin.Bytes, "again-early", delivery.DispatchDecision{Hash: d.DefinitionHash, Revision: d.Revision}, 409), "operation_state_conflict")
	for range 4 { // pauses of 2, 4, 8 and 16 seconds, without waiting for them
		if d, err = engine.Work(ctx, scope, d.ID); err != nil || d.State != "retry" {
			t.Fatal(d, err)
		}
		if d.Attempts < 4 {
			again, err := engine.Command(ctx, scope, d.ID, "again-"+secure.NewID(), "retry", d.DefinitionHash, d.Revision)
			if err != nil {
				t.Fatal(err)
			}
			d = again.Delivery
		}
	}
	for _, from := range []string{path, "/outbound-deliveries?limit=10"} {
		var answer struct {
			delivery.DispatchDeliveryView
			Deliveries []delivery.DeliveryListItem `json:"deliveries"`
		}
		if err = json.Unmarshal(ask("GET", from, admin.Bytes, "", nil, 200), &answer); err != nil {
			t.Fatal(err)
		}
		reason, next := answer.Reason, answer.NextAt
		if len(answer.Deliveries) == 1 {
			reason, next = answer.Deliveries[0].Reason, answer.Deliveries[0].NextAt
		}
		if reason != "receiver_connection_failed" || next == nil || !next.After(time.Now()) {
			t.Fatalf("%s says %q until %v", from, reason, next)
		}
	}
	decision := delivery.DispatchDecision{Hash: d.DefinitionHash, Revision: d.Revision}
	refused(ask("POST", path+"/retry", limited, "again-limited", decision, 403), "permission_denied")
	refused(ask("POST", path+"/retry", admin.Bytes, "again-stale", delivery.DispatchDecision{Hash: d.DefinitionHash, Revision: d.Revision - 1}, 409), "revision_conflict")
	var changed deliveryChanged
	if json.Unmarshal(ask("POST", path+"/retry", admin.Bytes, "again-now", decision, 200), &changed) != nil || changed.State != "retry" || changed.Revision != d.Revision+1 || changed.Replayed {
		t.Fatal("due now", changed)
	}
	if json.Unmarshal(ask("POST", path+"/retry", admin.Bytes, "again-now", decision, 200), &changed) != nil || !changed.Replayed || changed.Revision != d.Revision+1 {
		t.Fatal("the same request twice", changed)
	}
	if d, err = engine.Work(ctx, scope, d.ID); err != nil || d.Attempts != 5 {
		t.Fatal("a delivery that is due now", d, err)
	}

	// The step of a run, by an account that may only run workflows.
	runs := &workflow.Service{Custody: service}
	registered, err := runs.RegisterConnection(ctx, scope, "again-connection", workflow.ConnectionRequest{Address: "127.0.0.1:9", User: "receiver", Directory: "/inbox", HostPublicFile: hostPub, KeyFile: key, KeyPublicFile: keyPub})
	var connection workflow.ConnectionView
	if err != nil || json.Unmarshal(registered.Resource, &connection) != nil {
		t.Fatal(err)
	}
	drafted, err := runs.Draft(ctx, scope, "again-draft", workflow.DraftRequest{Definition: workflow.Definition{Schema: 1, Name: "again", Steps: []workflow.Step{{ID: "send", Kind: "sftp.deliver",
		Connection: workflow.Reference{ID: connection.ID, Version: 1, Hash: connection.Hash}, Filename: "again.csv"}}}})
	var cfg store.Configuration
	if err != nil || json.Unmarshal(drafted.Resource, &cfg) != nil {
		t.Fatal(err)
	}
	if _, err = runs.Decide(ctx, scope, cfg.ID, 1, "again-approve-workflow", "approve", workflow.Decision{Hash: cfg.Hash, Revision: 1}); err != nil {
		t.Fatal(err)
	}
	started, err := runs.Run(ctx, scope, "again-run", workflow.RunRequest{Workflow: workflow.Reference{ID: cfg.ID, Version: 1, Hash: cfg.Hash}, FileID: file.ID})
	var r store.WorkflowRun
	if err != nil || json.Unmarshal(started.Resource, &r) != nil {
		t.Fatal(err)
	}
	path = "/workflow-runs/" + r.ID
	refused(ask("POST", path+"/retry", admin.Bytes, "run-early", workflow.Decision{Hash: cfg.Hash, Revision: r.Revision}, 409), "operation_state_conflict")
	if _, err = runs.Work(ctx, scope, r.ID, "run-work"); err != nil {
		t.Fatal(err)
	}
	view, err := runs.Status(ctx, scope, r.ID)
	if err != nil {
		t.Fatal(err)
	}
	now := workflow.Decision{Hash: cfg.Hash, Revision: view.Run.Revision}
	refused(ask("POST", path+"/retry", limited, "run-limited", now, 403), "permission_denied")
	refused(ask("POST", path+"/retry", admin.Bytes, "run-stale", workflow.Decision{Hash: cfg.Hash, Revision: now.Revision + 5}, 409), "revision_conflict")
	var result struct {
		Replayed bool             `json:"replayed"`
		Resource workflow.RunView `json:"resource"`
	}
	if json.Unmarshal(ask("POST", path+"/retry", admin.Bytes, "run-now", now, 200), &result) != nil || result.Replayed || result.Resource.ObservedState != "running" || result.Resource.Steps[0].State != "retry" {
		t.Fatalf("the run's step is due now: %+v", result)
	}
	if json.Unmarshal(ask("POST", path+"/retry", admin.Bytes, "run-now", now, 200), &result) != nil || !result.Replayed {
		t.Fatal("the same request twice")
	}
	if _, err = runs.Work(ctx, scope, r.ID, "run-work"); err != nil {
		t.Fatal("a step that is due now", err)
	}
}

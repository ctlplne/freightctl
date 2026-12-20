//go:build integration

package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/checks"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/ctlplne/freightctl/internal/workflow"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestMCPStockClientTypedProcessingWorksWithoutReceiveAdapterAndKeepsApprovalOutsideTools(t *testing.T) {
	mcpStockClientTypedProcessing(t, false)
}

func TestMCPStockClientProducerOutputSelectionKeepsDefaultIngressAndApprovalOutsideTools(t *testing.T) {
	mcpStockClientTypedProcessing(t, true)
}

func TestMCPStockClientComposedSourceNeedsFreshChecksAndSeparateApprovalWithReceiveDisabled(t *testing.T) {
	mcpStockClientTypedProcessingProfile(t, true, true)
}

func mcpStockClientTypedProcessing(t *testing.T, producerBound bool) {
	mcpStockClientTypedProcessingProfile(t, producerBound, false)
}

func mcpStockClientTypedProcessingProfile(t *testing.T, producerBound, composed bool) {
	service, manager, admin, server := browserAPI(t, 600*time.Second)
	if _, _, err := service.ExchangeLimits(); err == nil {
		t.Fatal("fixture unexpectedly enabled receive adapter")
	}
	cookie, csrf := loginBrowser(t, server, manager, admin)
	prefix := "/v1/tenants/" + manager.Tenant + "/partners/" + manager.Partner
	token, participant := exchangeAPIParticipant(t, server, prefix, cookie, csrf, []string{"read", "write", "check_run", "workflow_manage", "workflow_approve", "workflow_execute"})
	actor := store.Scope{Tenant: manager.Tenant, Partner: manager.Partner, TokenHash: secure.Digest(token.Bytes)}
	control := &checks.Service{Custody: service}
	policy, err := checks.Normalize(checks.Policy{Schema: 1, Kind: "csv", Columns: []checks.Column{{Name: "account", Type: "text", Required: true, MaxBytes: 32}}, MaxBytes: 8192, MaxRows: 4, MaxRecordBytes: 1024, TimeoutSeconds: 2})
	if err != nil {
		t.Fatal(err)
	}
	input, err := control.Register(t.Context(), manager, "tools-input-policy", checks.PolicyRequest{Definition: policy})
	if err != nil {
		t.Fatal(err)
	}
	var inputPolicy store.Configuration
	_ = json.Unmarshal(input.Resource, &inputPolicy)
	body := "account\n0001\n"
	source, _, err := service.Accept(t.Context(), actor, "tools-input", int64(len(body)), secure.Digest([]byte(body)), strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = control.Run(t.Context(), actor, source.ID, "tools-source-check"); err != nil {
		t.Fatal(err)
	}
	output := policy
	output.Schema = 2
	output.Kind = "json_records"
	var outputPolicy store.Configuration
	if producerBound {
		registered, err := control.RegisterOutputPolicy(t.Context(), manager, "tools-producer-output-policy", checks.OutputPolicyRequest{Producer: participant.Actor, Definition: output})
		if err != nil {
			t.Fatal(err)
		}
		var record checks.OutputPolicyRecord
		if json.Unmarshal(registered.Resource, &record) != nil || record.Policy == nil {
			t.Fatal("producer output contract")
		}
		outputPolicy = *record.Policy
	} else {
		registered, err := control.Register(t.Context(), manager, "tools-output-policy", checks.PolicyRequest{ExpectedVersion: 1, Definition: output})
		if err != nil {
			t.Fatal(err)
		}
		if json.Unmarshal(registered.Resource, &outputPolicy) != nil {
			t.Fatal("default output contract")
		}
	}
	rules, err := checks.NormalizeRecordProjection(policy, checks.RecordProjection{Schema: 1, Kind: "record_projection", SourcePolicyHash: inputPolicy.Hash, OutputKind: "json_records", Columns: []checks.ProjectionColumn{{Source: "account", Target: "account"}}})
	if err != nil {
		t.Fatal(err)
	}
	definition := workflow.Definition{Schema: 3, Name: "PRIVATE_WORKFLOW_NAME", Processing: &workflow.ProcessingTask{ID: "project", Kind: "records.project", Definition: rules, OutputPolicy: workflow.Reference{ID: outputPolicy.ID, Version: outputPolicy.Version, Hash: outputPolicy.Hash}, Reason: "PRIVATE_PROCESSING_REASON"}}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	httpClient := *server.Client()
	httpClient.Transport = mcpCredentialTransport{next: httpClient.Transport, token: token, origin: server.URL}
	httpClient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	client := mcp.NewClient(&mcp.Implementation{Name: "freightctl-typed-processing-stock-client", Version: "1"}, &mcp.ClientOptions{Capabilities: &mcp.ClientCapabilities{}})
	session, err := client.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: server.URL + prefix + "/mcp", HTTPClient: &httpClient, MaxRetries: -1}, &mcp.ClientSessionOptions{ProtocolVersion: mcpProtocolVersion})
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	call := func(name string, args map[string]any) map[string]any {
		t.Helper()
		reply, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "freightctl." + name, Arguments: args})
		if err != nil || reply.IsError {
			t.Fatal("stock typed processing call failed", name, err)
		}
		raw, err := json.Marshal(reply.StructuredContent)
		if err != nil || strings.Contains(string(raw), "PRIVATE_") || strings.Contains(string(raw), body) || strings.Contains(string(raw), "storage_id") || strings.Contains(string(raw), "staging_slots") || strings.Contains(string(raw), "namespace_root\"") {
			t.Fatal("private fields entered model context", err)
		}
		var value map[string]any
		if json.Unmarshal(raw, &value) != nil {
			t.Fatal("reply")
		}
		return value
	}
	described := call("processing_contracts", map[string]any{"file_id": source.ID})
	if described["profile"] != "record-processing-contracts-v1" {
		t.Fatal("no current source contract")
	}
	if producerBound {
		selected := call("processing_contracts", map[string]any{"file_id": source.ID, "output_policy": store.OnboardingReference{ID: outputPolicy.ID, Version: outputPolicy.Version, Hash: outputPolicy.Hash}})
		if selected["profile"] != "record-processing-contracts-v2" {
			t.Fatal("stock client did not select explicit producer contract")
		}
		current, err := control.Policy(t.Context(), manager)
		if err != nil || current.ID != inputPolicy.ID || current.Version != inputPolicy.Version || current.Hash != inputPolicy.Hash || current.State != "active" {
			t.Fatal("model metadata selection replaced default ingress", err)
		}
	}
	call("validate_workflow", map[string]any{"request": workflow.PreviewRequest{Definition: definition, FileID: source.ID}})
	proposed := call("propose_workflow", map[string]any{"request": workflow.DraftRequest{Definition: definition}, "request_key": "typed-proposal"})
	id := proposed["workflow_id"].(string)
	hash := proposed["definition_hash"].(string)
	listed := call("list_processing_workflows", map[string]any{"limit": 1})
	rows, ok := listed["workflows"].([]any)
	if !ok || len(rows) != 1 || listed["execution_readiness"] != "not-checked" {
		t.Fatal("stock processing catalog missing bounded metadata")
	}
	row, ok := rows[0].(map[string]any)
	if !ok || row["state"] != "draft" || row["approval_current"] != false {
		t.Fatal("catalog claimed unapproved execution")
	}
	ref, ok := row["workflow"].(map[string]any)
	if !ok || ref["id"] != id || ref["hash"] != hash {
		t.Fatal("catalog selected a different task")
	}
	request := workflow.RunRequest{Workflow: workflow.Reference{ID: id, Version: 1, Hash: hash}, FileID: source.ID}
	unapproved, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "freightctl.start_processing_workflow", Arguments: map[string]any{"request": request, "request_key": "not-approved"}})
	if err != nil || !unapproved.IsError {
		t.Fatal("tool supplied its own approval", err)
	}
	_, _ = exchangeAPIRequest(t, server, "POST", prefix+"/workflows/"+id+"/1/approve", nil, map[string]string{"Authorization": "Bearer " + string(token.Bytes), "Idempotency-Key": "separate-human-approval"}, exchangeAPIJSON(t, workflow.Decision{Hash: hash, Revision: 1}), 200)
	accepted := call("start_processing_workflow", map[string]any{"request": request, "request_key": "typed-run"})
	run := accepted["run_id"].(string)
	if accepted["acceptance"] != "recorded-run-and-processing-intent-only" || accepted["current"] != "not-checked" {
		t.Fatal("acceptance promised output")
	}
	worked := call("work_processing_workflow", map[string]any{"run_id": run, "request_key": "typed-work"})
	status := worked["status"].(map[string]any)
	p := status["processing"].(map[string]any)
	file := p["output_file_id"].(string)
	if status["observed_state"] != "attention" || status["observed_reason"] != "output_held" || p["output_released_at_observation"] != false {
		t.Fatal("tool processing implied release")
	}
	if _, _, err = service.Download(ctx, actor, file); !errors.Is(err, store.ErrState) {
		t.Fatal("held output leaked", err)
	}
	replay := call("work_processing_workflow", map[string]any{"run_id": run, "request_key": "typed-work"})
	if replay["replayed"] != true || replay["attempt"].(map[string]any)["current"] != "not-checked" {
		t.Fatal("old key reinterpreted current work")
	}
	call("inspect_processing_workflow", map[string]any{"run_id": run})
	// The run is in the agent's own run list without knowing its ID: the
	// same page GET workflow-runs serves; a malformed page is refused.
	runs := call("list_workflow_runs", map[string]any{"limit": 100})
	_, served := exchangeAPIRequest(t, server, "GET", prefix+"/workflow-runs?limit=100", nil, map[string]string{"Authorization": "Bearer " + string(token.Bytes)}, nil, 200)
	var https map[string]any
	if json.Unmarshal(served, &https) != nil || !reflect.DeepEqual(runs, https) || !strings.Contains(string(served), `"id":"`+run+`"`) {
		t.Fatalf("the agent's run list %v differs from the served one %s", runs, served)
	}
	if bad, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "freightctl.list_workflow_runs", Arguments: map[string]any{"limit": 101}}); err != nil || !bad.IsError {
		t.Fatal("a malformed run page was answered", err)
	}
	// Filtered by the run's own state, the agent's page is the served one.
	runState := ""
	for _, x := range runs["runs"].([]any) {
		if row := x.(map[string]any); row["id"] == run {
			runState = row["state"].(string)
		}
	}
	inState := call("list_workflow_runs", map[string]any{"limit": 100, "state": runState})
	_, servedInState := exchangeAPIRequest(t, server, "GET", prefix+"/workflow-runs?limit=100&state="+runState, nil, map[string]string{"Authorization": "Bearer " + string(token.Bytes)}, nil, 200)
	var httpsInState map[string]any
	if json.Unmarshal(servedInState, &httpsInState) != nil || !reflect.DeepEqual(inState, httpsInState) {
		t.Fatalf("the agent's %s runs %v differ from the served ones %s", runState, inState, servedInState)
	}
	if bad, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "freightctl.list_workflow_runs", Arguments: map[string]any{"state": "done"}}); err != nil || !bad.IsError {
		t.Fatal("an unknown run state was answered", err)
	}
	if composed {
		if _, err := control.Run(ctx, actor, file, "tools-composed-source-check"); err != nil {
			t.Fatal(err)
		}
		registered, err := control.RegisterOutputPolicy(ctx, manager, "tools-composed-output", checks.OutputPolicyRequest{Producer: participant.Actor, Definition: policy})
		if err != nil {
			t.Fatal(err)
		}
		var record checks.OutputPolicyRecord
		if json.Unmarshal(registered.Resource, &record) != nil || record.Policy == nil {
			t.Fatal("composed output contract")
		}
		ref := record.Policy
		metadata := call("processing_contracts", map[string]any{"file_id": file, "output_policy": store.OnboardingReference{ID: ref.ID, Version: ref.Version, Hash: ref.Hash}})
		if metadata["profile"] != "record-processing-contracts-v3" || metadata["source_origin"] == nil {
			t.Fatal("stock client lost composed source provenance")
		}
		rules, err := checks.NormalizeRecordProjection(output, checks.RecordProjection{Schema: 1, Kind: "record_projection", SourcePolicyHash: outputPolicy.Hash, OutputKind: "csv", Columns: []checks.ProjectionColumn{{Source: "account", Target: "account"}}})
		if err != nil {
			t.Fatal(err)
		}
		definition := workflow.Definition{Schema: 3, Name: "PRIVATE_COMPOSED_TASK", Processing: &workflow.ProcessingTask{ID: "project", Kind: "records.project", Definition: rules, OutputPolicy: workflow.Reference{ID: ref.ID, Version: ref.Version, Hash: ref.Hash}, Reason: "PRIVATE_COMPOSED_REASON"}}
		call("validate_workflow", map[string]any{"request": workflow.PreviewRequest{Definition: definition, FileID: file}})
		proposed := call("propose_workflow", map[string]any{"request": workflow.DraftRequest{Definition: definition}, "request_key": "composed-proposal"})
		id, hash := proposed["workflow_id"].(string), proposed["definition_hash"].(string)
		request := workflow.RunRequest{Workflow: workflow.Reference{ID: id, Version: 1, Hash: hash}, FileID: file}
		unapproved, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "freightctl.start_processing_workflow", Arguments: map[string]any{"request": request, "request_key": "composed-not-approved"}})
		if err != nil || !unapproved.IsError {
			t.Fatal("first task supplied second approval", err)
		}
		_, _ = exchangeAPIRequest(t, server, "POST", prefix+"/workflows/"+id+"/1/approve", nil, map[string]string{"Authorization": "Bearer " + string(token.Bytes), "Idempotency-Key": "composed-separate-approval"}, exchangeAPIJSON(t, workflow.Decision{Hash: hash, Revision: 1}), 200)
		accepted := call("start_processing_workflow", map[string]any{"request": request, "request_key": "composed-run"})
		worked := call("work_processing_workflow", map[string]any{"run_id": accepted["run_id"], "request_key": "composed-work"})
		status := worked["status"].(map[string]any)
		output := status["processing"].(map[string]any)
		if status["observed_reason"] != "output_held" || output["output_released_at_observation"] != false || output["output_file_id"] == file {
			t.Fatal("composed tools inherited release or reused input")
		}
	}
}

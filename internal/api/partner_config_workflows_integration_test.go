//go:build integration

package api

import (
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/partnerconfig"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/ctlplne/freightctl/internal/workflow"
)

// Over HTTPS, the partner file's workflow definitions take the same path as
// config-plan and config-apply: POST configuration/plan names the workflow
// whose definition differs as a draft, POST configuration/apply with that
// plan's digest drafts exactly that new version (read back as a draft over
// the workflow route), and the next plan has nothing pending.
func TestPartnerConfigurationOverHTTPSDraftsWorkflowDefinitions(t *testing.T) {
	service, manager, admin, server := browserAPI(t, 2*time.Minute)
	cookie, csrf := loginBrowser(t, server, manager, admin)
	prefix := "/v1/tenants/" + manager.Tenant + "/partners/" + manager.Partner
	token, participant := exchangeAPIParticipant(t, server, prefix, cookie, csrf, []string{"read", "admin", "connections_manage", "workflow_manage", "workflow_approve"})
	actor := store.Scope{Tenant: participant.Tenant, Partner: participant.Partner, TokenHash: secure.Digest(token.Bytes)}
	dir := t.TempDir()
	host, client := filepath.Join(dir, "host"), filepath.Join(dir, "client")
	if err := secure.GenerateSSHHostIdentity(host, host+".pub"); err != nil {
		t.Fatal(err)
	}
	if err := secure.GenerateSSHHostIdentity(client, client+".pub"); err != nil {
		t.Fatal(err)
	}
	flows := &workflow.Service{Custody: service}
	registered, err := flows.RegisterConnection(t.Context(), actor, "config-https-connection", workflow.ConnectionRequest{Address: "127.0.0.1:9", User: "receiver", Directory: "/inbox",
		HostPublicFile: host + ".pub", KeyFile: client, KeyPublicFile: client + ".pub"})
	var connection workflow.ConnectionView
	if err != nil || json.Unmarshal(registered.Resource, &connection) != nil {
		t.Fatal("register the receiver connection", err)
	}
	definition := func(filename string) workflow.Definition {
		return workflow.Definition{Schema: 1, Name: "settlement", Steps: []workflow.Step{{ID: "send", Kind: "sftp.deliver",
			Connection: workflow.Reference{ID: connection.ID, Version: connection.Version, Hash: connection.Hash}, Filename: filename}}}
	}
	drafted, err := flows.Draft(t.Context(), actor, "config-https-v1", workflow.DraftRequest{Definition: definition("first.csv")})
	var v1 store.Configuration
	if err != nil || json.Unmarshal(drafted.Resource, &v1) != nil {
		t.Fatal(err)
	}
	if _, err = flows.Decide(t.Context(), actor, v1.ID, 1, "config-https-v1-approve", "approve", workflow.Decision{Hash: v1.Hash, Revision: v1.Revision}); err != nil {
		t.Fatal(err)
	}
	headers := map[string]string{"Authorization": "Bearer " + string(token.Bytes)}
	configuration := map[string]any{"schema": partnerconfig.Schema, "workflows": []map[string]any{{"id": v1.ID, "definition": definition("changed.csv")}}}
	_, changedHash, _ := workflow.DefinitionHash(definition("changed.csv"))
	_, raw := exchangeAPIRequest(t, server, "POST", prefix+"/configuration/plan", nil, headers, exchangeAPIJSON(t, configuration), 200)
	var plan partnerconfig.Plan
	if json.Unmarshal(raw, &plan) != nil || plan.Pending != 1 || len(plan.Changes) != 1 || plan.Changes[0].Resource != "workflow" || plan.Changes[0].Action != "draft" ||
		plan.Changes[0].ExpectedRevision != 1 {
		t.Fatalf("plan over HTTPS: %s", raw)
	}
	body := exchangeAPIJSON(t, map[string]any{"configuration": configuration, "plan_sha256": plan.PlanSHA256})
	_, raw = exchangeAPIRequest(t, server, "POST", prefix+"/configuration/apply", nil, headers, body, 200)
	var applied struct {
		Report struct {
			Outcomes []partnerconfig.Outcome `json:"outcomes"`
		} `json:"report"`
		PendingAfter int `json:"pending_after"`
	}
	if json.Unmarshal(raw, &applied) != nil || applied.PendingAfter != 0 || len(applied.Report.Outcomes) != 1 || applied.Report.Outcomes[0].Revision != 2 {
		t.Fatalf("apply over HTTPS: %s", raw)
	}
	_, raw = exchangeAPIRequest(t, server, "GET", prefix+"/workflows/"+v1.ID+"/2", nil, headers, nil, 200)
	var v2 store.Configuration
	if json.Unmarshal(raw, &v2) != nil || v2.State != "draft" || v2.Hash != changedHash {
		t.Fatalf("version 2 over HTTPS: %s", raw)
	}
}

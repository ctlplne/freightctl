//go:build integration

package api

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/ctlplne/freightctl/internal/workflow"
)

// TestFormLimitsFollowTheServersLargestFile: a form never promises, and a
// submitter is never told they may send, a larger file than the server
// stores (serve --max-file-bytes; 8 MiB in this fixture). Publishing a
// larger limit is refused; a form left from a higher server limit shows the
// server's on its page; a declared file over it is refused before a
// submission is recorded, so it neither uses up the form nor waits forever.
func TestFormLimitsFollowTheServersLargestFile(t *testing.T) {
	service, scope, admin, server := browserAPI(t, time.Minute)
	ctx := context.Background()
	if service.MaxFile != 8<<20 {
		t.Fatalf("fixture's largest file %d, want 8 MiB", service.MaxFile)
	}
	base := "/v1/tenants/" + scope.Tenant + "/partners/" + scope.Partner
	if _, err := service.PathCommand(ctx, scope, "limit-inbox", store.PathCommand{Operation: "mkdir", Path: "/forms"}); err != nil {
		t.Fatal(err)
	}
	flows := &workflow.Service{Custody: service}
	draft, err := flows.Draft(ctx, scope, "limit-workflow", workflow.DraftRequest{Definition: workflow.Definition{Schema: 2, Name: "Keep for review", Steps: []workflow.Step{},
		Program: &workflow.Program{Nodes: []workflow.ProgramNode{{Kind: "keep_local", Reason: "local_review_required"}}}}})
	if err != nil {
		t.Fatal(err)
	}
	var w store.Configuration
	if err = json.Unmarshal(draft.Resource, &w); err != nil {
		t.Fatal(err)
	}
	decided, err := flows.Decide(ctx, scope, w.ID, w.Version, "limit-workflow-approve", "approve", workflow.Decision{Hash: w.Hash, Revision: w.Revision})
	if err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(decided.Resource, &w); err != nil {
		t.Fatal(err)
	}
	as := func(key string) map[string]string {
		h := map[string]string{"Authorization": "Bearer " + string(admin.Bytes), "Content-Type": "application/json"}
		if key != "" {
			h["Idempotency-Key"] = key
		}
		return h
	}
	input := store.FormInput{Title: "Large drawings", Instructions: "Upload one drawing.", Inbox: "/forms", MaxBytes: 16 << 20, Extensions: []string{".dwg"},
		Workflow: store.FormWorkflow{ID: w.ID, Version: w.Version, Hash: w.Hash}, MaxSubmissions: 5, ExpiresInSeconds: 86400}
	refusal := func(raw []byte, code string) {
		t.Helper()
		if !strings.Contains(string(raw), `"error":"`+code+`"`) {
			t.Fatalf("refusal %s, want %s", raw, code)
		}
	}

	// Publishing more than the server stores is refused; exactly its limit
	// is fine.
	body, _ := json.Marshal(input)
	_, raw := exchangeAPIRequest(t, server, "POST", base+"/forms", nil, as("publish-too-large"), body, 400)
	refusal(raw, "form_max_bytes_over_server_limit")
	input.MaxBytes = 8 << 20
	body, _ = json.Marshal(input)
	exchangeAPIRequest(t, server, "POST", base+"/forms", nil, as("publish-at-limit"), body, 201)

	// A form left from a time the server stored more (written here through
	// the store, as the CLI does, which does not know the server's flag).
	input.MaxBytes = 16 << 20
	issue, err := service.DB.PublishForm(ctx, scope, "publish-before-lowering", input)
	if err != nil {
		t.Fatal(err)
	}
	public := "/v1/shared/" + scope.Tenant + "/" + scope.Partner + "/forms/" + issue.Form.ID
	view, _ := json.Marshal(formViewRequest{Secret: issue.Secret})
	_, raw = exchangeAPIRequest(t, server, "POST", public+"/view", nil, map[string]string{"Content-Type": "application/json"}, view, 200)
	var page store.PublicForm
	if json.Unmarshal(raw, &page) != nil || page.MaxBytes != 8<<20 {
		t.Fatalf("the page offers %d bytes, want the server's 8 MiB: %s", page.MaxBytes, raw)
	}
	submit := func(key string, size int64, status int) []byte {
		t.Helper()
		b, _ := json.Marshal(formSubmitRequest{Secret: issue.Secret, Key: key, Answers: json.RawMessage(`{}`), FileName: "plan.dwg", FileSize: size, FileSHA256: secure.Digest([]byte(key))})
		_, raw := exchangeAPIRequest(t, server, "POST", public+"/submissions", nil, map[string]string{"Content-Type": "application/json"}, b, status)
		return raw
	}
	refusal(submit("over-the-server", 8<<20+1, 413), "form_file_too_large")
	_, raw = exchangeAPIRequest(t, server, "GET", base+"/forms/"+issue.Form.ID, nil, as(""), nil, 200)
	var owner store.Form
	if json.Unmarshal(raw, &owner) != nil || owner.Submissions != 0 {
		t.Fatalf("a refused file was recorded as a submission: %s", raw)
	}
	var receipt store.SubmissionReceipt
	if raw = submit("within-the-server", 4096, 201); json.Unmarshal(raw, &receipt) != nil || receipt.Ordinal != 1 {
		t.Fatalf("a file within the server's limit: %s", raw)
	}
	t.Logf("forms follow the server's largest file: publishing 16 MiB refused, a 16 MiB form shows 8 MiB, an 8 MiB+1 file refused before it was recorded")
}

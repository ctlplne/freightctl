//go:build integration

package api

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/ctlplne/freightctl/internal/workflow"
)

// A form's link is all a submitter needs, so anyone holding one can send a
// file as slowly as they like. That must cost only themselves: while stock
// curl trickles a form's file in, another tenant's upload finishes at once.
func TestASlowFormSubmitterHoldsUpNobody(t *testing.T) {
	service, scope, _, server, references := browserAPIWithReferences(t, time.Minute)
	ctx := t.Context()
	if _, err := service.PathCommand(ctx, scope, "slow-form-inbox", store.PathCommand{Operation: "mkdir", Path: "/forms"}); err != nil {
		t.Fatal(err)
	}
	flows := &workflow.Service{Custody: service}
	draft, err := flows.Draft(ctx, scope, "slow-form-workflow", workflow.DraftRequest{Definition: workflow.Definition{Schema: 2, Name: "Keep for review", Steps: []workflow.Step{},
		Program: &workflow.Program{Nodes: []workflow.ProgramNode{{Kind: "keep_local", Reason: "local_review_required"}}}}})
	if err != nil {
		t.Fatal(err)
	}
	var w store.Configuration
	if err = json.Unmarshal(draft.Resource, &w); err != nil {
		t.Fatal(err)
	}
	decided, err := flows.Decide(ctx, scope, w.ID, w.Version, "slow-form-approve", "approve", workflow.Decision{Hash: w.Hash, Revision: w.Revision})
	if err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(decided.Resource, &w); err != nil {
		t.Fatal(err)
	}
	issue, err := service.DB.PublishForm(ctx, scope, "slow-form", store.FormInput{Title: "Site photos", Instructions: "Send one archive.", Inbox: "/forms", MaxBytes: 4 << 20, Extensions: []string{".zip"},
		Workflow: store.FormWorkflow{ID: w.ID, Version: w.Version, Hash: w.Hash}, MaxSubmissions: 5, ExpiresInSeconds: 86400})
	if err != nil {
		t.Fatal(err)
	}
	data := bytes.Repeat([]byte("p"), 1<<20)
	public := "/v1/shared/" + scope.Tenant + "/" + scope.Partner + "/forms/" + issue.Form.ID
	body, _ := json.Marshal(formSubmitRequest{Secret: issue.Secret, Key: "slow", Answers: json.RawMessage(`{}`), FileName: "photos.zip", FileSize: int64(len(data)), FileSHA256: secure.Digest(data)})
	_, raw := exchangeAPIRequest(t, server, "POST", public+"/submissions", nil, map[string]string{"Content-Type": "application/json"}, body, 201)
	var receipt store.SubmissionReceipt
	if err = json.Unmarshal(raw, &receipt); err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	ca, file, headers := filepath.Join(dir, "ca.pem"), filepath.Join(dir, "photos.zip"), filepath.Join(dir, "headers")
	for path, content := range map[string][]byte{ca: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), file: data, headers: []byte(formSecretHeader + ": " + issue.Secret + "\n")} {
		if err = os.WriteFile(path, content, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	out := filepath.Join(dir, "answer")
	slow := exec.CommandContext(ctx, "curl", "--silent", "--show-error", "--cacert", ca, "--max-time", "60", "--limit-rate", "100k", "-H", "@"+headers, "--upload-file", file,
		"--output", out, "--write-out", "%{http_code}", server.URL+public+"/submissions/"+receipt.ID+"/file")
	var status bytes.Buffer
	slow.Stdout = &status
	if err = slow.Start(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(3 * time.Second)

	// Another tenant, with its own account, sends a file meanwhile.
	token := filepath.Join(dir, "other.token")
	if err = secure.WriteToken(token); err != nil {
		t.Fatal(err)
	}
	other := store.Scope{Tenant: secure.NewID(), Partner: secure.NewID()}
	if err = store.Provision(context.WithoutCancel(ctx), references.Admin, other.Tenant, other.Partner, token); err != nil {
		t.Fatal(err)
	}
	secret, err := secure.ReadSecret(token, 64)
	if err != nil {
		t.Fatal(err)
	}
	defer secret.Close()
	quick := []byte("an ordinary delivery note\n")
	request, _ := http.NewRequestWithContext(ctx, "POST", server.URL+"/v1/tenants/"+other.Tenant+"/partners/"+other.Partner+"/files", bytes.NewReader(quick))
	for name, value := range map[string]string{"Authorization": "Bearer " + string(secret.Bytes), "Idempotency-Key": "quick", "X-File-Size": "26", "X-Content-SHA256": secure.Digest(quick)} {
		request.Header.Set(name, value)
	}
	began := time.Now()
	response, err := server.Client().Do(request)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if took := time.Since(began); response.StatusCode != 201 || took > 3*time.Second || slow.ProcessState != nil {
		t.Fatalf("another tenant's upload while a form submitter was slow: %d after %v", response.StatusCode, took)
	}
	if err = slow.Wait(); err != nil || status.String() != "200" {
		answer, _ := os.ReadFile(out)
		t.Fatalf("the slow submitter's own file: %v %s %s", err, status.String(), strings.TrimSpace(string(answer)))
	}
}

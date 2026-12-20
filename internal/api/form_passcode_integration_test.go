//go:build integration

package api

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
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

// TestSecureFormPasscodeOverHTTPSWithStockCurl: the owner publishes a form
// that also asks for a passcode and gets it once; the public view says a
// passcode is needed; stock curl's submission without it or with a wrong
// one is refused (401 form_passcode_rejected), with the right one (in any
// case) it is received and its bytes start the workflow; five wrong
// passcodes in a row lock the form (429 form_locked), even for the right
// one, and the owner sees the count and the lock.
func TestSecureFormPasscodeOverHTTPSWithStockCurl(t *testing.T) {
	service, scope, admin, server := browserAPI(t, time.Minute)
	ctx := context.Background()
	base := "/v1/tenants/" + scope.Tenant + "/partners/" + scope.Partner
	if _, err := service.PathCommand(ctx, scope, "passcode-form-inbox", store.PathCommand{Operation: "mkdir", Path: "/guarded"}); err != nil {
		t.Fatal(err)
	}
	flows := &workflow.Service{Custody: service}
	draft, err := flows.Draft(ctx, scope, "passcode-form-workflow", workflow.DraftRequest{Definition: workflow.Definition{Schema: 2, Name: "Review a guarded invoice", Steps: []workflow.Step{},
		Program: &workflow.Program{Nodes: []workflow.ProgramNode{{Kind: "keep_local", Reason: "local_review_required"}}}}})
	if err != nil {
		t.Fatal(err)
	}
	var w store.Configuration
	if err = json.Unmarshal(draft.Resource, &w); err != nil {
		t.Fatal(err)
	}
	decided, err := flows.Decide(ctx, scope, w.ID, w.Version, "passcode-form-workflow-approve", "approve", workflow.Decision{Hash: w.Hash, Revision: w.Revision})
	if err != nil || json.Unmarshal(decided.Resource, &w) != nil {
		t.Fatal(err)
	}
	as := func(key string) map[string]string {
		h := map[string]string{"Authorization": "Bearer " + string(admin.Bytes), "Content-Type": "application/json"}
		if key != "" {
			h["Idempotency-Key"] = key
		}
		return h
	}
	input := store.FormInput{Title: "Guarded invoices", Inbox: "/guarded", MaxBytes: 4096, Extensions: []string{".csv"},
		Fields:   []store.FormField{{ID: "company", Label: "Company", Kind: "text", Required: true}},
		Workflow: store.FormWorkflow{ID: w.ID, Version: w.Version, Hash: w.Hash}, MaxSubmissions: 20, ExpiresInSeconds: 86400, PasscodeRequired: true}
	body, _ := json.Marshal(input)
	_, raw := exchangeAPIRequest(t, server, "POST", base+"/forms", nil, as("passcode-publish"), body, 201)
	var issue store.FormIssue
	if json.Unmarshal(raw, &issue) != nil || len(issue.Secret) != 64 || len(issue.Passcode) != 11 || !issue.Form.PasscodeRequired {
		t.Fatalf("publish: %s", raw)
	}
	if _, raw = exchangeAPIRequest(t, server, "POST", base+"/forms", nil, as("passcode-publish"), body, 200); strings.Contains(string(raw), issue.Passcode) {
		t.Fatal("a replay showed the passcode again")
	}

	dir := t.TempDir()
	ca := filepath.Join(dir, "ca.pem")
	if err = os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	write := func(name string, content []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, content, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	curl := func(args ...string) (string, string) {
		t.Helper()
		cmd := exec.Command("curl", append([]string{"--silent", "--show-error", "--cacert", ca, "--max-time", "20", "--write-out", "\n%{http_code}"}, args...)...)
		var out, errOut bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &errOut
		if err := cmd.Run(); err != nil {
			t.Fatalf("curl: %v %s", err, errOut.String())
		}
		i := strings.LastIndex(out.String(), "\n")
		return out.String()[:i], out.String()[i+1:]
	}
	public := server.URL + "/v1/shared/" + scope.Tenant + "/" + scope.Partner + "/forms/" + issue.Form.ID
	post := func(name, path string, value any) (string, string) {
		raw, _ := json.Marshal(value)
		return curl("-H", "Content-Type: application/json", "--data-binary", "@"+write(name, raw), public+path)
	}
	out, code := post("view.json", "/view", formViewRequest{Secret: issue.Secret})
	var view store.PublicForm
	if code != "200" || json.Unmarshal([]byte(out), &view) != nil || !view.PasscodeRequired || strings.Contains(out, issue.Passcode) {
		t.Fatalf("view answered %s %s", code, out)
	}
	content := []byte("company,total\nAcme,10\n")
	n := 0
	submit := func(passcode string) (string, string) {
		n++
		key := "guarded-" + string(rune('a'+n))
		return post(key+".json", "/submissions", formSubmitRequest{Secret: issue.Secret, Key: key, Answers: json.RawMessage(`{"company":"Acme"}`),
			FileName: "invoice.csv", FileSize: int64(len(content)), FileSHA256: secure.Digest(content), Passcode: passcode})
	}
	wrong := "0000-00000"
	if issue.Passcode == "00000-00000" {
		wrong = "11111-11111"
	}
	for _, p := range []string{"", wrong} {
		if out, code = submit(p); code != "401" || !strings.Contains(out, "form_passcode_rejected") {
			t.Fatalf("passcode %q answered %s %s", p, code, out)
		}
	}
	out, code = submit(strings.ToLower(issue.Passcode))
	var receipt store.SubmissionReceipt
	if code != "201" || json.Unmarshal([]byte(out), &receipt) != nil || receipt.State != "received" {
		t.Fatalf("the right passcode answered %s %s", code, out)
	}
	out, code = curl("-X", "PUT", "-H", "@"+write("secret.header", []byte(formSecretHeader+": "+issue.Secret+"\n")), "-H", "Content-Type: application/octet-stream",
		"--data-binary", "@"+write("invoice.csv", content), public+"/submissions/"+receipt.ID+"/file")
	if code != "200" || !strings.Contains(out, `"started"`) {
		t.Fatalf("the upload answered %s %s", code, out)
	}
	for i := 1; i <= store.FormPasscodeFailures; i++ {
		out, code = submit(wrong)
		if i < store.FormPasscodeFailures && code != "401" || i == store.FormPasscodeFailures && (code != "429" || !strings.Contains(out, "form_locked")) {
			t.Fatalf("wrong passcode %d answered %s %s", i, code, out)
		}
	}
	if out, code = submit(issue.Passcode); code != "429" || !strings.Contains(out, "form_locked") {
		t.Fatalf("the right passcode during the lock answered %s %s", code, out)
	}
	_, raw = exchangeAPIRequest(t, server, "GET", base+"/forms/"+issue.Form.ID, nil, as(""), nil, 200)
	var owned store.Form
	if json.Unmarshal(raw, &owned) != nil || owned.PasscodeFailures != 5 || owned.LockedUntil == nil || owned.Submissions != 1 || strings.Contains(string(raw), issue.Passcode) {
		t.Fatalf("the owner's view: %s", raw)
	}
}

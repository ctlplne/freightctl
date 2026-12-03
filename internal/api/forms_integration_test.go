//go:build integration

package api

import (
	"bytes"
	"context"
	"encoding/csv"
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

// TestSecureFormsOverHTTPSWithStockCurl has an owner publish a secure form
// over HTTPS, and a submitter with no account read it, answer it and upload
// one file with the system's stock curl. The owner then reads the
// submissions as JSON and as formula-safe CSV and closes the form.
func TestSecureFormsOverHTTPSWithStockCurl(t *testing.T) {
	service, scope, admin, server := browserAPI(t, time.Minute)
	ctx := context.Background()
	base := "/v1/tenants/" + scope.Tenant + "/partners/" + scope.Partner
	if _, err := service.PathCommand(ctx, scope, "form-inbox", store.PathCommand{Operation: "mkdir", Path: "/forms"}); err != nil {
		t.Fatal(err)
	}
	flows := &workflow.Service{Custody: service}
	draft, err := flows.Draft(ctx, scope, "form-workflow", workflow.DraftRequest{Definition: workflow.Definition{Schema: 2, Name: "Review a supplier invoice", Steps: []workflow.Step{},
		Program: &workflow.Program{Nodes: []workflow.ProgramNode{{Kind: "keep_local", Reason: "local_review_required"}}}}})
	if err != nil {
		t.Fatal(err)
	}
	var w store.Configuration
	if err = json.Unmarshal(draft.Resource, &w); err != nil {
		t.Fatal(err)
	}
	decided, err := flows.Decide(ctx, scope, w.ID, w.Version, "form-workflow-approve", "approve", workflow.Decision{Hash: w.Hash, Revision: w.Revision})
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
	input := store.FormInput{Title: "Supplier invoices", Instructions: "Upload one invoice as CSV.", Inbox: "/forms", MaxBytes: 4096, Extensions: []string{".csv"},
		Fields: []store.FormField{
			{ID: "company", Label: "Company", Kind: "text", Required: true},
			{ID: "amount", Label: "Invoice total", Kind: "number", Required: true},
			{ID: "consent", Label: "I may share this file", Kind: "checkbox", Required: true},
		},
		Workflow: store.FormWorkflow{ID: w.ID, Version: w.Version, Hash: w.Hash}, MaxSubmissions: 5, ExpiresInSeconds: 86400}
	body, _ := json.Marshal(input)
	exchangeAPIRequest(t, server, "POST", base+"/forms", nil, as("publish-extra"), append(body[:len(body)-1:len(body)-1], []byte(`,"extra":1}`)...), 400)
	_, raw := exchangeAPIRequest(t, server, "POST", base+"/forms", nil, as("publish-1"), body, 201)
	var issue store.FormIssue
	if json.Unmarshal(raw, &issue) != nil || len(issue.Secret) != 64 || issue.Form.Status != "open" {
		t.Fatalf("publish: %s", raw)
	}
	if _, raw = exchangeAPIRequest(t, server, "POST", base+"/forms", nil, as("publish-1"), body, 200); strings.Contains(string(raw), issue.Secret) {
		t.Fatal("a replay showed the link secret again")
	}

	// The submitter's side, with stock curl. Secrets travel through files.
	dir := t.TempDir()
	ca := filepath.Join(dir, "ca.pem")
	if err = os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	write := func(name string, content []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, content, 0600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	curl := func(args ...string) (string, string) {
		t.Helper()
		cmd := exec.Command("curl", append([]string{"--silent", "--show-error", "--cacert", ca, "--max-time", "20", "--write-out", "\n%{http_code}"}, args...)...)
		cmd.Dir = dir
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
	if out, code := post("wrong-view.json", "/view", formViewRequest{Secret: strings.Repeat("0", 64)}); code != "404" || !strings.Contains(out, "form_not_found") {
		t.Fatalf("a wrong secret answered %s %s", code, out)
	}
	out, code := post("view.json", "/view", formViewRequest{Secret: issue.Secret})
	var view store.PublicForm
	if code != "200" || json.Unmarshal([]byte(out), &view) != nil || view.Title != input.Title || len(view.Fields) != 3 || strings.Contains(out, "/forms") || strings.Contains(out, w.ID) {
		t.Fatalf("view answered %s %s", code, out)
	}

	// A spreadsheet formula in an answer, and a negative number.
	content := []byte("invoice,amount\nA-17,-12.50\n")
	submit := formSubmitRequest{Secret: issue.Secret, Key: "submission-1", Answers: json.RawMessage(`{"company":"=HYPERLINK(\"https://example.invalid\")","amount":"-12.50","consent":true}`),
		FileName: "invoice.csv", FileSize: int64(len(content)), FileSHA256: secure.Digest(content)}
	missing := submit
	missing.Key, missing.Answers = "submission-missing", json.RawMessage(`{"company":"Acme","amount":"12"}`)
	if out, code = post("missing.json", "/submissions", missing); code != "400" || !strings.Contains(out, "form_answers_invalid") {
		t.Fatalf("a missing required answer answered %s %s", code, out)
	}
	wrongType := submit
	wrongType.Key, wrongType.FileName = "submission-pdf", "invoice.pdf"
	if out, code = post("pdf.json", "/submissions", wrongType); code != "400" || !strings.Contains(out, "form_file_invalid") {
		t.Fatalf("a disallowed extension answered %s %s", code, out)
	}
	out, code = post("submit.json", "/submissions", submit)
	var receipt store.SubmissionReceipt
	if code != "201" || json.Unmarshal([]byte(out), &receipt) != nil || receipt.State != "received" || receipt.Ordinal != 1 {
		t.Fatalf("submit answered %s %s", code, out)
	}
	if out, code = post("submit.json", "/submissions", submit); code != "200" || !strings.Contains(out, receipt.ID) {
		t.Fatalf("a replayed submission answered %s %s", code, out)
	}
	changed := submit
	changed.Answers = json.RawMessage(`{"company":"Other","amount":"1","consent":true}`)
	if out, code = post("changed.json", "/submissions", changed); code != "409" || !strings.Contains(out, "form_submission_conflict") {
		t.Fatalf("a reused key answered %s %s", code, out)
	}
	upload := func(name, submission string, bytes []byte, secret string) (string, string) {
		return curl("-X", "PUT", "-H", "@"+write(name+".header", []byte(formSecretHeader+": "+secret+"\n")), "-H", "Content-Type: application/octet-stream",
			"--data-binary", "@"+write(name, bytes), public+"/submissions/"+submission+"/file")
	}
	if out, code = upload("tampered.csv", receipt.ID, []byte("invoice,amount\nA-17,-99.50\n"), issue.Secret); code != "422" || !strings.Contains(out, "integrity_mismatch") {
		t.Fatalf("tampered bytes answered %s %s", code, out)
	}
	if out, code = upload("short.csv", receipt.ID, content[:10], issue.Secret); code != "400" || !strings.Contains(out, "form_file_invalid") {
		t.Fatalf("a short body answered %s %s", code, out)
	}
	if out, code = upload("stranger.csv", receipt.ID, content, strings.Repeat("0", 64)); code != "404" {
		t.Fatalf("bytes without the link secret answered %s %s", code, out)
	}
	out, code = upload("invoice.csv", receipt.ID, content, issue.Secret)
	var done workflow.FormSubmissionResult
	if code != "200" || json.Unmarshal([]byte(out), &done) != nil || done.State != "started" || done.ID != receipt.ID {
		t.Fatalf("upload answered %s %s", code, out)
	}
	if out, code = upload("again.csv", receipt.ID, content, issue.Secret); code != "200" || !strings.Contains(out, `"started"`) {
		t.Fatalf("a retried upload answered %s %s", code, out)
	}
	path := "/forms/1-" + receipt.ID[:8] + "-invoice.csv"
	if _, raw = exchangeAPIRequest(t, server, "GET", base+"/namespace/file?path="+path, nil, as(""), nil, 200); !bytes.Equal(raw, content) {
		t.Fatal("the inbox does not hold the exact submitted bytes")
	}

	// The owner reads the submissions as JSON pages and as CSV.
	_, raw = exchangeAPIRequest(t, server, "GET", base+"/forms/"+issue.Form.ID+"/submissions?limit=1", nil, as(""), nil, 200)
	var page FormSubmissionPage
	if json.Unmarshal(raw, &page) != nil || len(page.Submissions) != 1 || page.NextAfter != 1 || page.Submissions[0].RunID == "" || page.Submissions[0].State != "started" {
		t.Fatalf("submissions: %s", raw)
	}
	exchangeAPIRequest(t, server, "GET", base+"/forms/"+issue.Form.ID+"/submissions?limit=0", nil, as(""), nil, 400)
	exchangeAPIRequest(t, server, "GET", base+"/forms/"+issue.Form.ID+"/submissions?other=1", nil, as(""), nil, 400)
	response, raw := exchangeAPIRequest(t, server, "GET", base+"/forms/"+issue.Form.ID+"/submissions/export", nil, as(""), nil, 200)
	if !strings.HasPrefix(response.Header.Get("Content-Type"), "text/csv") {
		t.Fatal("export content type", response.Header.Get("Content-Type"))
	}
	rows, err := csv.NewReader(bytes.NewReader(raw)).ReadAll()
	if err != nil || len(rows) != 3 || rows[0][11] != "company" || rows[2][0] != "# end" || rows[2][1] != "1" {
		t.Fatalf("export: %q %v", raw, err)
	}
	if rows[1][11] != `'=HYPERLINK("https://example.invalid")` || rows[1][12] != "-12.50" || rows[1][13] != "true" || rows[1][1] != receipt.ID {
		t.Fatalf("export row: %q", rows[1])
	}
	_, raw = exchangeAPIRequest(t, server, "POST", base+"/forms/"+issue.Form.ID+"/submissions/"+receipt.ID+"/start", nil, as(""), nil, 200)
	if !strings.Contains(string(raw), page.Submissions[0].RunID) {
		t.Fatalf("an owner restart of a started submission: %s", raw)
	}

	// A received submission whose bytes never came cannot be started.
	second := submit
	second.Key = "submission-2"
	out, code = post("second.json", "/submissions", second)
	var pending store.SubmissionReceipt
	if code != "201" || json.Unmarshal([]byte(out), &pending) != nil || pending.Ordinal != 2 {
		t.Fatalf("second submission answered %s %s", code, out)
	}
	if _, raw = exchangeAPIRequest(t, server, "POST", base+"/forms/"+issue.Form.ID+"/submissions/"+pending.ID+"/start", nil, as(""), nil, 409); !strings.Contains(string(raw), "form_submission_state") {
		t.Fatalf("start before bytes: %s", raw)
	}

	// Closing stops the link at once.
	_, raw = exchangeAPIRequest(t, server, "POST", base+"/forms/"+issue.Form.ID+"/close", nil, as("close-1"), nil, 200)
	var closed store.FormResult
	if json.Unmarshal(raw, &closed) != nil || closed.Form.Status != "closed" {
		t.Fatalf("close: %s", raw)
	}
	if out, code = post("closed-view.json", "/view", formViewRequest{Secret: issue.Secret}); code != "410" || !strings.Contains(out, "form_closed") {
		t.Fatalf("a closed form answered %s %s", code, out)
	}
	if out, code = upload("late.csv", pending.ID, content, issue.Secret); code != "410" || !strings.Contains(out, "form_closed") {
		t.Fatalf("bytes for a closed form answered %s %s", code, out)
	}
	_, raw = exchangeAPIRequest(t, server, "GET", base+"/forms", nil, as(""), nil, 200)
	var list formList
	if json.Unmarshal(raw, &list) != nil || len(list.Forms) != 1 || list.Forms[0].Submissions != 2 || strings.Contains(string(raw), issue.Secret) {
		t.Fatalf("forms: %s", raw)
	}
}

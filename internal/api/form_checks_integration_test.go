//go:build integration

package api

import (
	"bytes"
	"encoding/json"
	"encoding/pem"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/checks"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/ctlplne/freightctl/internal/workflow"
)

// TestFormFilesPassIntakeChecksOverHTTPS: in a workspace that holds every new
// file, somebody with only a form link sends one with stock curl and gets
// their receipt; the owner sees it held, runs its checks and releases it, and
// the form's workflow starts by itself.
func TestFormFilesPassIntakeChecksOverHTTPS(t *testing.T) {
	service, scope, admin, server := browserAPI(t, time.Minute)
	ctx := t.Context()
	base := "/v1/tenants/" + scope.Tenant + "/partners/" + scope.Partner
	if _, err := service.PathCommand(ctx, scope, "inbox", store.PathCommand{Operation: "mkdir", Path: "/forms"}); err != nil {
		t.Fatal(err)
	}
	flows := &workflow.Service{Custody: service}
	draft, err := flows.Draft(ctx, scope, "workflow", workflow.DraftRequest{Definition: workflow.Definition{Schema: 2, Name: "Review payroll", Steps: []workflow.Step{},
		Program: &workflow.Program{Nodes: []workflow.ProgramNode{{Kind: "keep_local", Reason: "local_review_required"}}}}})
	if err != nil {
		t.Fatal(err)
	}
	var w store.Configuration
	if err = json.Unmarshal(draft.Resource, &w); err != nil {
		t.Fatal(err)
	}
	if _, err = flows.Decide(ctx, scope, w.ID, w.Version, "approve", "approve", workflow.Decision{Hash: w.Hash, Revision: w.Revision}); err != nil {
		t.Fatal(err)
	}
	owner := func(method, path, key string, value any, status int, into any) string {
		t.Helper()
		headers := map[string]string{"Authorization": "Bearer " + string(admin.Bytes)}
		var body []byte
		if value != nil {
			headers["Content-Type"] = "application/json"
			body, _ = json.Marshal(value)
		}
		if key != "" {
			headers["Idempotency-Key"] = key
		}
		_, raw := exchangeAPIRequest(t, server, method, base+path, nil, headers, body, status)
		if into != nil && json.Unmarshal(raw, into) != nil {
			t.Fatalf("%s %s answered %s", method, path, raw)
		}
		return string(raw)
	}
	var issue store.FormIssue
	owner("POST", "/forms", "publish", store.FormInput{Title: "Payroll files", Fields: []store.FormField{}, Inbox: "/forms", MaxBytes: 4096, Extensions: []string{".csv"},
		Workflow: store.FormWorkflow{ID: w.ID, Version: w.Version, Hash: w.Hash}, MaxSubmissions: 5, ExpiresInSeconds: 86400}, 201, &issue)
	policy, err := checks.Normalize(checks.Policy{Schema: 1, Kind: "csv", Columns: []checks.Column{{Name: "account", Type: "text", Required: true}, {Name: "amount", Type: "decimal", Required: true, Precision: 12, Scale: 2}}})
	if err != nil {
		t.Fatal(err)
	}
	owner("POST", "/intake-policy", "policy", checks.PolicyRequest{Definition: policy}, 200, nil)

	dir := t.TempDir()
	write := func(name string, content []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, content, 0600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	ca := write("ca.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}))
	curl := func(want string, args ...string) []byte {
		t.Helper()
		cmd := exec.CommandContext(ctx, "curl", append([]string{"--silent", "--show-error", "--cacert", ca, "--max-time", "20", "--write-out", "\n%{http_code}"}, args...)...)
		var said bytes.Buffer
		cmd.Stderr = &said
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("curl: %v %s", err, said.String())
		}
		body, code := out[:max(0, len(out)-4)], string(out[max(0, len(out)-3):])
		if code != want {
			t.Fatalf("curl was answered %s %s, want %s", code, body, want)
		}
		return body
	}
	public := server.URL + "/v1/shared/" + scope.Tenant + "/" + scope.Partner + "/forms/" + issue.Form.ID + "/submissions"
	send := func(name, content string) workflow.FormSubmissionResult {
		t.Helper()
		request, _ := json.Marshal(formSubmitRequest{Secret: issue.Secret, Key: name, Answers: json.RawMessage(`{}`), FileName: name, FileSize: int64(len(content)), FileSHA256: secure.Digest([]byte(content))})
		var receipt store.SubmissionReceipt
		if json.Unmarshal(curl("201", "-H", "Content-Type: application/json", "--data-binary", "@"+write(name+".json", request), public), &receipt) != nil {
			t.Fatal("no receipt")
		}
		var done workflow.FormSubmissionResult
		if json.Unmarshal(curl("200", "-H", "@"+write("secret.txt", []byte(formSecretHeader+": "+issue.Secret)), "--upload-file", write(name, []byte(content)), public+"/"+receipt.ID+"/file"), &done) != nil || done.ID != receipt.ID {
			t.Fatal(done)
		}
		return done
	}
	seen := func(id string) store.Submission {
		t.Helper()
		var page FormSubmissionPage
		owner("GET", "/forms/"+issue.Form.ID+"/submissions", "", nil, 200, &page)
		for _, s := range page.Submissions {
			if s.ID == id {
				return s
			}
		}
		t.Fatal("no submission", id)
		return store.Submission{}
	}
	check := func(file string) *store.FileCheck {
		t.Helper()
		owner("POST", "/checks/"+file+"/run", secure.NewID(), nil, 200, nil)
		var view checks.View
		owner("GET", "/checks/"+file, "", nil, 200, &view)
		return view.Check
	}

	good := send("payroll.csv", "account,amount\n0001,1200.00\n")
	if good.State != "accepted" {
		t.Fatalf("the submitter's receipt says %q", good.State)
	}
	held := seen(good.ID)
	if held.State != "accepted" || held.FileCheck != "held" {
		t.Fatal(held)
	}
	if said := owner("POST", "/forms/"+issue.Form.ID+"/submissions/"+good.ID+"/start", "", nil, 409, nil); !strings.Contains(said, "form_submission_held") {
		t.Fatal(said)
	}
	c := check(held.FileID)
	if s := seen(good.ID); s.State != "accepted" || s.FileCheck != "passed" {
		t.Fatal(s)
	}
	owner("POST", "/checks/"+held.FileID+"/release", "release", checks.ReleaseDecision{SHA256: held.FileSHA256, PolicyHash: c.PolicyHash, ReportHash: c.ReportHash, Revision: c.Revision}, 200, nil)
	if s := seen(good.ID); s.State != "started" || s.FileCheck != "" || s.RunID == "" {
		t.Fatal("the release did not start the form's workflow", s)
	}
	_, content := exchangeAPIRequest(t, server, "GET", base+"/files/"+held.FileID, nil, map[string]string{"Authorization": "Bearer " + string(admin.Bytes)}, nil, 200)
	if secure.Digest(content) != good.FileSHA256 {
		t.Fatal("the released file is not the one that was sent")
	}

	bad := send("broken.csv", "account,amount\n0002,a lot\n")
	refused := seen(bad.ID)
	if c = check(refused.FileID); bad.State != "accepted" || c.State != "rejected" {
		t.Fatal(bad.State, c.State)
	}
	if s := seen(bad.ID); s.State != "accepted" || s.FileCheck != "rejected" {
		t.Fatal(s)
	}
	t.Log("stock curl sent two files through a form: the good one started its workflow on release, the broken one was refused by its checks and started nothing")
}

// TestFormFileInPiecesWithStockCurl: the same without a browser. Stock curl
// sends a file in pieces through a form link, and every misplaced or damaged
// piece is refused with a reason.
func TestFormFileInPiecesWithStockCurl(t *testing.T) {
	service, scope, _, server := browserAPI(t, time.Minute)
	ctx := t.Context()
	if _, err := service.PathCommand(ctx, scope, "inbox", store.PathCommand{Operation: "mkdir", Path: "/forms"}); err != nil {
		t.Fatal(err)
	}
	flows := &workflow.Service{Custody: service}
	draft, err := flows.Draft(ctx, scope, "workflow", workflow.DraftRequest{Definition: workflow.Definition{Schema: 2, Name: "Review payroll", Steps: []workflow.Step{},
		Program: &workflow.Program{Nodes: []workflow.ProgramNode{{Kind: "keep_local", Reason: "local_review_required"}}}}})
	if err != nil {
		t.Fatal(err)
	}
	var w store.Configuration
	if err = json.Unmarshal(draft.Resource, &w); err != nil {
		t.Fatal(err)
	}
	if _, err = flows.Decide(ctx, scope, w.ID, w.Version, "approve", "approve", workflow.Decision{Hash: w.Hash, Revision: w.Revision}); err != nil {
		t.Fatal(err)
	}
	issue, err := service.DB.PublishForm(ctx, scope, "publish", store.FormInput{Title: "Payroll files", Fields: []store.FormField{}, Inbox: "/forms", MaxBytes: 1 << 20, Extensions: []string{".csv"},
		Workflow: store.FormWorkflow{ID: w.ID, Version: w.Version, Hash: w.Hash}, MaxSubmissions: 5, ExpiresInSeconds: 86400})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	write := func(name string, content []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, content, 0600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	ca := write("ca.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}))
	secret, wrong := write("secret.txt", []byte(formSecretHeader+": "+issue.Secret)), write("wrong.txt", []byte(formSecretHeader+": "+strings.Repeat("0", len(issue.Secret))))
	curl := func(want, says string, args ...string) []byte {
		t.Helper()
		out, err := exec.CommandContext(ctx, "curl", append([]string{"--silent", "--show-error", "--cacert", ca, "--max-time", "20", "--write-out", "\n%{http_code}"}, args...)...).Output()
		if err != nil {
			t.Fatal("curl", err)
		}
		body, code := out[:max(0, len(out)-4)], string(out[max(0, len(out)-3):])
		if code != want || !strings.Contains(string(body), says) {
			t.Fatalf("curl was answered %s %s, want %s %s", code, body, want, says)
		}
		return body
	}
	content := bytes.Repeat([]byte("0001,1200.00\n"), 20_000) // 260 kB
	request, _ := json.Marshal(formSubmitRequest{Secret: issue.Secret, Key: "pieces", Answers: json.RawMessage(`{}`), FileName: "large.csv", FileSize: int64(len(content)), FileSHA256: secure.Digest(content)})
	submissions := server.URL + "/v1/shared/" + scope.Tenant + "/" + scope.Partner + "/forms/" + issue.Form.ID + "/submissions"
	var receipt store.SubmissionReceipt
	if json.Unmarshal(curl("201", "", "-H", "Content-Type: application/json", "--data-binary", "@"+write("request.json", request), submissions), &receipt) != nil {
		t.Fatal("no receipt")
	}
	file := submissions + "/" + receipt.ID + "/file"
	piece := func(want, says, secret string, from, to, offset int, digest string) {
		t.Helper()
		curl(want, says, "-X", "PATCH", "-H", "@"+secret, "-H", "Upload-Offset: "+strconv.Itoa(offset), "-H", "X-Content-SHA256: "+digest, "-H", "Content-Type: application/octet-stream", "--data-binary", "@"+write("piece", content[from:to]), file)
	}
	const first = 100 << 10
	curl("200", `"committed_offset":0,"min_piece_bytes":65536`, "-H", "@"+secret, file)
	curl("404", "form_not_found", "-H", "@"+wrong, file)
	piece("404", "form_not_found", wrong, 0, first, 0, secure.Digest(content[:first]))
	piece("422", "integrity_mismatch", secret, 0, first, 0, secure.Digest([]byte("other")))
	piece("409", "revision_conflict", secret, first, 2*first, first, secure.Digest(content[first:2*first]))
	piece("400", "form_file_invalid", secret, 0, 1000, 0, secure.Digest(content[:1000]))
	piece("200", `"committed_offset":102400`, secret, 0, first, 0, secure.Digest(content[:first]))
	piece("200", `"committed_offset":102400`, secret, 0, first, 0, secure.Digest(content[:first]))
	curl("409", "", "-X", "POST", "-H", "@"+secret, file+"/complete")
	piece("200", `"committed_offset":260000`, secret, first, len(content), first, secure.Digest(content[first:]))
	curl("400", "invalid_form_command", "-H", "@"+secret, "--data-binary", "something", file+"/complete")
	curl("200", `"state":"started"`, "-X", "POST", "-H", "@"+secret, file+"/complete")
	curl("200", `"state":"started"`, "-X", "POST", "-H", "@"+secret, file+"/complete")
	curl("200", `"committed_offset":260000`, "-H", "@"+secret, file)
	_, list, err := service.DB.FormSubmissions(ctx, scope, issue.Form.ID, 0, 10)
	if err != nil || len(list) != 1 {
		t.Fatal(list, err)
	}
	_, stored, err := service.Download(ctx, scope, list[0].FileID)
	if err != nil {
		t.Fatal(err)
	}
	defer stored.Close()
	if got, _ := io.ReadAll(stored); !bytes.Equal(got, content) {
		t.Fatal("the stored file differs")
	}
}

//go:build integration && sharebrowser && (linux || darwin)

package api

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/audit"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/ctlplne/freightctl/internal/workflow"
)

// TestFormNativeBrowserPublishesSubmitsStartsExportsAndCloses serves the
// embedded UI from the real HTTPS API on real PostgreSQL and drives it with a
// real sandboxed Chromium-family browser as a form owner and as a submitter
// who starts with nothing but the form link.
func TestFormNativeBrowserPublishesSubmitsStartsExportsAndCloses(t *testing.T) {
	service, scope, _, _ := browserAPI(t, 10*time.Minute)
	ctx, cancel := context.WithTimeout(t.Context(), 150*time.Second)
	defer cancel()
	private, err := os.MkdirTemp("../../.private", "freightctl-browser-form-")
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

	// A form owner who is not an administrator: read, write, list and the
	// workflow permissions its form needs, and nothing else.
	credential := filepath.Join(private, "owner.credential")
	if err = secure.WriteToken(credential); err != nil {
		t.Fatal(err)
	}
	secret, err := secure.ReadSecret(credential, 64)
	if err != nil {
		t.Fatal(err)
	}
	command := store.AccountCommand{Operation: "create", ID: secure.NewID(), CredentialHash: secure.Digest(secret.Bytes),
		Policy: &store.AccountPolicy{Label: "browser form owner", Root: "/", Permissions: []string{"list", "read", "workflow_approve", "workflow_execute", "workflow_manage", "write"}}}
	secret.Close()
	if _, err = service.DB.ChangeAccount(ctx, scope, "create-browser-form-owner", command); err != nil {
		t.Fatal(err)
	}
	owner := store.Scope{Tenant: scope.Tenant, Partner: scope.Partner, TokenHash: command.CredentialHash}
	if _, err = service.PathCommand(ctx, owner, "browser-form-inbox", store.PathCommand{Operation: "mkdir", Path: "/forms"}); err != nil {
		t.Fatal(err)
	}
	flows := &workflow.Service{Custody: service}
	name := "Review a supplier invoice"
	draft, err := flows.Draft(ctx, owner, "browser-form-workflow", workflow.DraftRequest{Definition: workflow.Definition{Schema: 2, Name: name, Steps: []workflow.Step{},
		Program: &workflow.Program{Nodes: []workflow.ProgramNode{{Kind: "keep_local", Reason: "local_review_required"}}}}})
	if err != nil {
		t.Fatal(err)
	}
	var w store.Configuration
	if err = json.Unmarshal(draft.Resource, &w); err != nil {
		t.Fatal(err)
	}
	if decided, err := flows.Decide(ctx, owner, w.ID, w.Version, "browser-form-approve", "approve", workflow.Decision{Hash: w.Hash, Revision: w.Revision}); err != nil || json.Unmarshal(decided.Resource, &w) != nil {
		t.Fatal(err)
	}
	upload := filepath.Join(private, "invoice-A-17.csv")
	content := []byte("invoice,amount\nA-17,-12.50\n" + strings.Repeat("line,0\n", 4096))
	if err = os.WriteFile(upload, content, 0o600); err != nil {
		t.Fatal(err)
	}
	config, result := filepath.Join(private, "config.json"), filepath.Join(private, "result.json")
	wire, _ := json.Marshal(map[string]any{"origin": server.URL, "certificate_der": base64.StdEncoding.EncodeToString(server.Certificate().Raw),
		"tenant": scope.Tenant, "partner": scope.Partner, "owner_credential": credential, "workflow_id": w.ID, "workflow_version": w.Version, "workflow_name": name,
		"private": private, "upload": upload, "export": filepath.Join(private, "submissions.csv"), "result": result})
	if err = os.WriteFile(config, wire, 0o600); err != nil {
		t.Fatal(err)
	}
	log, err := os.OpenFile(filepath.Join(private, "browser.log"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	child := exec.CommandContext(ctx, "node", "../../scripts/form-browser.mjs", config)
	child.Cancel = func() error { return child.Process.Signal(os.Interrupt) }
	child.WaitDelay = 5 * time.Second
	child.Stdout, child.Stderr = log, log
	runErr := child.Run()
	var observed struct {
		Phase       string   `json:"phase"`
		Browser     string   `json:"browser"`
		Node        string   `json:"node"`
		Form        string   `json:"form_id_prefix"`
		SHA256      string   `json:"file_sha256"`
		Refusals    []string `json:"refusals"`
		Scrubbed    bool     `json:"secret_left_address_bar"`
		Started     bool     `json:"started"`
		Neutralized bool     `json:"csv_neutralized"`
		Axe         int      `json:"accessibility"`
		External    int      `json:"external_requests"`
	}
	raw, _ := os.ReadFile(result)
	decodeErr := json.Unmarshal(raw, &observed)
	if runErr != nil || len(raw) > 4096 || decodeErr != nil || observed.Phase != "complete" || observed.Browser == "" || !observed.Scrubbed || !observed.Started ||
		!observed.Neutralized || observed.Axe != 4 || observed.External != 0 || len(observed.Refusals) != 3 || observed.SHA256 != secure.Digest(content) {
		t.Fatalf("native form browser proof failed at %q (%v), protected log %s", observed.Phase, runErr, filepath.Base(private))
	}
	// The database saw exactly what the screens claimed. Read through the
	// non-owner runtime role under the owner's scope, so row-level security
	// applies to the check too.
	tx, err := service.DB.Begin(ctx, owner)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Tx.Rollback(ctx)
	var formID, state, sha, path string
	var runs int
	if err = tx.Tx.QueryRow(ctx, `SELECT f.form_id::text,s.state,s.file_sha256,n.path,(SELECT count(*) FROM workflow_runs r WHERE r.run_id=s.run_id AND r.file_id=s.file_id AND r.workflow_hash=f.workflow_hash)
		FROM secure_forms f JOIN secure_form_submissions s USING(tenant_id,partner_id,form_id) JOIN namespace_entries n ON n.tenant_id=s.tenant_id AND n.partner_id=s.partner_id AND n.file_id=s.file_id
		WHERE f.state='closed'`).Scan(&formID, &state, &sha, &path, &runs); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(formID, observed.Form) || state != "started" || sha != secure.Digest(content) || runs != 1 || !strings.HasPrefix(path, "/forms/1-") || !strings.HasSuffix(path, "-invoice-A-17.csv") {
		t.Fatalf("form %s submission %s %s at %s with %d runs", formID, state, sha, path, runs)
	}
	var kinds []string
	rows, err := tx.Tx.Query(ctx, `SELECT kind||':'||coalesce(payload->>'operation','') FROM events WHERE kind LIKE 'SecureForm%' ORDER BY happened_at,event_id`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var k string
		if err = rows.Scan(&k); err != nil {
			t.Fatal(err)
		}
		kinds = append(kinds, k)
	}
	rows.Close()
	// The submitter's one wrong passcode is counted before the right one.
	want := "SecureFormChanged:publish,SecureFormChanged:fail,SecureFormChanged:submit,SecureFormSubmissionAccepted:,SecureFormSubmissionStarted:,SecureFormChanged:close"
	if strings.Join(kinds, ",") != want {
		t.Fatalf("form event history %v, want %s", kinds, want)
	}
	t.Logf("sandboxed %s, Node %s: owner published a form bound to an approved workflow; the submitter's wrong answer and wrong passcode were refused, then %d verified bytes arrived and started one run; the owner exported formula-safe CSV and closed the form, and the link stopped working; %d axe checks", observed.Browser, observed.Node, len(content), observed.Axe)
}

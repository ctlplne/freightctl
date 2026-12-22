//go:build integration && sharebrowser

package api

import (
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
	"github.com/ctlplne/freightctl/internal/checks"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/ctlplne/freightctl/internal/workflow"
)

// TestFormChecksNativeBrowser runs scripts/form-checks-browser.mjs: two files
// sent through a form link are held, and the owner's release starts the good
// one's workflow.
func TestFormChecksNativeBrowser(t *testing.T) {
	service, scope, _, _ := browserAPI(t, 10*time.Minute)
	ctx, cancel := context.WithTimeout(t.Context(), 240*time.Second)
	defer cancel()
	private, err := os.MkdirTemp("../../.private", "freightctl-browser-form-checks-")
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
	in := func(name string) string { return filepath.Join(private, name) }
	if err = secure.DevCertificate(in("tls.crt"), in("tls.key")); err != nil {
		t.Fatal(err)
	}
	_, tlsConfig, err := secure.NativeProofTLS(in("tls.crt"), in("tls.key"))
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(NewWithOptions(service, &audit.Service{DB: service.DB}, Options{BrowserSessionLifetime: 10 * time.Minute}))
	server.TLS = tlsConfig
	server.Config.ReadHeaderTimeout = 5 * time.Second
	server.StartTLS()
	defer server.Close()

	// A form owner who may also run and release checks, and is otherwise no
	// administrator; the administrator sets the workspace's policy. A third
	// account manages intake and owns nothing.
	enroll := func(name, label string, permissions ...string) (string, store.Scope) {
		t.Helper()
		if err := secure.WriteToken(in(name)); err != nil {
			t.Fatal(err)
		}
		secret, err := secure.ReadSecret(in(name), 64)
		if err != nil {
			t.Fatal(err)
		}
		defer secret.Close()
		command := store.AccountCommand{Operation: "create", ID: secure.NewID(), CredentialHash: secure.Digest(secret.Bytes),
			Policy: &store.AccountPolicy{Label: label, Root: "/", Permissions: permissions}}
		if _, err = service.DB.ChangeAccount(ctx, scope, "create-"+command.ID, command); err != nil {
			t.Fatal(err)
		}
		return command.ID, store.Scope{Tenant: scope.Tenant, Partner: scope.Partner, TokenHash: command.CredentialHash}
	}
	ownerID, owner := enroll("owner.credential", "browser form owner", "check_release", "check_run", "list", "read", "workflow_approve", "workflow_execute", "workflow_manage", "write")
	enroll("keeper.credential", "browser intake keeper", "check_release", "check_run", "intake_manage", "list", "read", "write")
	if _, err = service.PathCommand(ctx, owner, "inbox", store.PathCommand{Operation: "mkdir", Path: "/forms"}); err != nil {
		t.Fatal(err)
	}
	flows := &workflow.Service{Custody: service}
	draft, err := flows.Draft(ctx, owner, "workflow", workflow.DraftRequest{Definition: workflow.Definition{Schema: 2, Name: "Review payroll", Steps: []workflow.Step{},
		Program: &workflow.Program{Nodes: []workflow.ProgramNode{{Kind: "keep_local", Reason: "local_review_required"}}}}})
	if err != nil {
		t.Fatal(err)
	}
	var w store.Configuration
	if err = json.Unmarshal(draft.Resource, &w); err != nil {
		t.Fatal(err)
	}
	if _, err = flows.Decide(ctx, owner, w.ID, w.Version, "approve", "approve", workflow.Decision{Hash: w.Hash, Revision: w.Revision}); err != nil {
		t.Fatal(err)
	}
	form, err := service.DB.PublishForm(ctx, owner, "publish", store.FormInput{Title: "Payroll files", Fields: []store.FormField{}, Inbox: "/forms", MaxBytes: 1 << 20, Extensions: []string{".csv"},
		Workflow: store.FormWorkflow{ID: w.ID, Version: w.Version, Hash: w.Hash}, MaxSubmissions: 5, ExpiresInSeconds: 86400})
	if err != nil {
		t.Fatal(err)
	}
	policy, err := checks.Normalize(checks.Policy{Schema: 1, Kind: "csv", Columns: []checks.Column{{Name: "account", Type: "text", Required: true}, {Name: "amount", Type: "decimal", Required: true, Precision: 12, Scale: 2}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = (&checks.Service{Custody: service}).Register(ctx, scope, "policy", checks.PolicyRequest{Definition: policy}); err != nil {
		t.Fatal(err)
	}

	config, _ := json.Marshal(map[string]any{"origin": server.URL, "certificate_der": base64.StdEncoding.EncodeToString(server.Certificate().Raw), "tenant": scope.Tenant, "partner": scope.Partner,
		"private": private, "owner_credential": in("owner.credential"), "owner_id": ownerID, "keeper_credential": in("keeper.credential"), "later": in("later.csv"), "link_file": in("link.txt"), "good": in("payroll.csv"), "bad": in("broken.csv"), "result": in("result.json")})
	for name, content := range map[string]string{
		"payroll.csv": "account,amount\n0001,1200.00\n",
		"broken.csv":  "account,amount\n0002,a lot\n",
		"later.csv":   "account,amount\n0003,15.50\n",
		"link.txt":    server.URL + "/#form=" + scope.Tenant + "/" + scope.Partner + "/" + form.Form.ID + "/" + form.Secret,
		"config.json": string(config),
	} {
		if err = os.WriteFile(in(name), []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	log, err := os.OpenFile(in("browser.log"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	child := exec.CommandContext(ctx, "node", "../../scripts/form-checks-browser.mjs", in("config.json"))
	child.Cancel = func() error { return child.Process.Signal(os.Interrupt) }
	child.WaitDelay = 5 * time.Second
	child.Stdout, child.Stderr = log, log
	runErr := child.Run()
	var observed struct {
		Phase    string   `json:"phase"`
		Browser  string   `json:"browser"`
		Node     string   `json:"node"`
		Told     []string `json:"told"`
		Started  bool     `json:"started_by_release"`
		Axe      int      `json:"accessibility"`
		External int      `json:"external_requests"`
	}
	raw, _ := os.ReadFile(in("result.json"))
	if runErr != nil || json.Unmarshal(raw, &observed) != nil || observed.Phase != "complete" || !observed.Started || observed.Axe != 4 || observed.External != 0 ||
		!slices.Equal(observed.Told, []string{"submitter:arrived", "owner:held", "owner:refused", "owner:passed", "keeper:released"}) {
		t.Fatalf("native form checks proof failed at %q (%v), protected log %s", observed.Phase, runErr, filepath.Base(private))
	}
	// The database agrees with the screens, read as the owner through the
	// runtime role.
	_, list, err := service.DB.FormSubmissions(ctx, owner, form.Form.ID, 0, 10)
	if err != nil || len(list) != 3 {
		t.Fatal(list, err)
	}
	for _, s := range list {
		if want := map[string]string{"payroll.csv": "started", "later.csv": "started", "broken.csv": "accepted rejected"}[s.FileName]; want != s.State+map[bool]string{true: " " + s.FileCheck}[s.FileCheck != ""] {
			t.Fatal(s)
		}
	}
	t.Logf("sandboxed %s, Node %s: two files sent through a form link were held; the owner's release started the good one's workflow and the broken one says why it never starts; whoever manages intake did the same for a third file; %d axe checks", observed.Browser, observed.Node, observed.Axe)
}

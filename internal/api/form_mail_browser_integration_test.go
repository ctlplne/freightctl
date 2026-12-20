//go:build integration && sharebrowser && securemailpeer && (linux || darwin)

package api

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/audit"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/notify"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/ctlplne/freightctl/internal/workflow"
)

// TestFormMailNativeBrowser: in a real browser a form owner has freightctl
// email a secure form's link from the Publish a form panel (only the
// configured domain is offered, and an outside address keeps Publish off);
// the owner's list says where it was emailed; a submitter with no account
// opens the link from the stock relay's spooled email in a fresh browser,
// types the passcode the owner passes on separately and sends one file, which
// starts the owner's approved workflow.
func TestFormMailNativeBrowser(t *testing.T) {
	service, scope, _, _ := browserAPI(t, 10*time.Minute)
	ctx, cancel := context.WithTimeout(t.Context(), 150*time.Second)
	defer cancel()
	private, err := os.MkdirTemp("../../.private", "freightctl-browser-form-mail-")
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
	if err = os.Mkdir(filepath.Join(private, "relay"), 0o700); err != nil {
		t.Fatal(err)
	}
	relay := startSecureRelay(t, filepath.Join(private, "relay"))
	caRef := filepath.Join(private, "relay-ca.pem")
	if err = os.WriteFile(caRef, relay.caPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	certFile, keyFile := filepath.Join(private, "tls.crt"), filepath.Join(private, "tls.key")
	if err = secure.DevCertificate(certFile, keyFile); err != nil {
		t.Fatal(err)
	}
	_, tlsConfig, err := secure.NativeProofTLS(certFile, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	var handler http.Handler = http.NotFoundHandler()
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { handler.ServeHTTP(w, r) }))
	server.TLS = tlsConfig
	server.Config.ReadHeaderTimeout = 5 * time.Second
	server.StartTLS()
	defer server.Close()
	lm := &notify.LinkMail{SchemaVersion: 1, LinkBase: server.URL, RecipientDomains: []string{"partner.example"},
		Relay: store.NotificationMail{Address: relay.address, ServerName: "relay.corp.example", CAReference: caRef, CASHA256: secure.Digest(relay.caPEM), From: "links@corp.example"}}
	if !lm.Valid() {
		t.Fatal("link mail fixture is invalid")
	}
	handler = NewWithOptions(service, &audit.Service{DB: service.DB}, Options{BrowserSessionLifetime: 10 * time.Minute, LinkMail: lm})

	// A form owner who is not an administrator.
	credential := filepath.Join(private, "owner.credential")
	if err = secure.WriteToken(credential); err != nil {
		t.Fatal(err)
	}
	secret, err := secure.ReadSecret(credential, 64)
	if err != nil {
		t.Fatal(err)
	}
	command := store.AccountCommand{Operation: "create", ID: secure.NewID(), CredentialHash: secure.Digest(secret.Bytes),
		Policy: &store.AccountPolicy{Label: "mailed form owner", Root: "/", Permissions: []string{"list", "read", "workflow_approve", "workflow_execute", "workflow_manage", "write"}}}
	secret.Close()
	if _, err = service.DB.ChangeAccount(ctx, scope, "create-mailed-form-owner", command); err != nil {
		t.Fatal(err)
	}
	owner := store.Scope{Tenant: scope.Tenant, Partner: scope.Partner, TokenHash: command.CredentialHash}
	if _, err = service.PathCommand(ctx, owner, "mailed-form-inbox", store.PathCommand{Operation: "mkdir", Path: "/statements"}); err != nil {
		t.Fatal(err)
	}
	flows := &workflow.Service{Custody: service}
	name := "Review a supplier statement"
	draft, err := flows.Draft(ctx, owner, "mailed-form-workflow", workflow.DraftRequest{Definition: workflow.Definition{Schema: 2, Name: name, Steps: []workflow.Step{},
		Program: &workflow.Program{Nodes: []workflow.ProgramNode{{Kind: "keep_local", Reason: "local_review_required"}}}}})
	if err != nil {
		t.Fatal(err)
	}
	var w store.Configuration
	if err = json.Unmarshal(draft.Resource, &w); err != nil {
		t.Fatal(err)
	}
	if decided, err := flows.Decide(ctx, owner, w.ID, w.Version, "mailed-form-approve", "approve", workflow.Decision{Hash: w.Hash, Revision: w.Revision}); err != nil || json.Unmarshal(decided.Resource, &w) != nil {
		t.Fatal(err)
	}
	upload := filepath.Join(private, "statement-Q4.csv")
	content := []byte("account,balance\nACME-1,1200.00\n" + strings.Repeat("line,0\n", 2048))
	if err = os.WriteFile(upload, content, 0o600); err != nil {
		t.Fatal(err)
	}
	config, result := filepath.Join(private, "config.json"), filepath.Join(private, "result.json")
	wire, _ := json.Marshal(map[string]any{"origin": server.URL, "certificate_der": base64.StdEncoding.EncodeToString(server.Certificate().Raw),
		"tenant": scope.Tenant, "partner": scope.Partner, "owner_credential": credential, "workflow_id": w.ID, "workflow_version": w.Version, "workflow_name": name,
		"spool": filepath.Join(private, "relay", "spool"), "private": private, "upload": upload, "result": result})
	if err = os.WriteFile(config, wire, 0o600); err != nil {
		t.Fatal(err)
	}
	log, err := os.OpenFile(filepath.Join(private, "browser.log"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	child := exec.CommandContext(ctx, "node", "../../scripts/form-mail-browser.mjs", config)
	child.Cancel = func() error { return child.Process.Signal(os.Interrupt) }
	child.WaitDelay = 5 * time.Second
	child.Stdout, child.Stderr = log, log
	runErr := child.Run()
	var observed struct {
		Phase    string `json:"phase"`
		Offered  bool   `json:"offered"`
		Outside  bool   `json:"outside_refused"`
		Mailed   bool   `json:"mailed"`
		Listed   bool   `json:"listed"`
		Passcode bool   `json:"passcode_in_email"`
		SHA256   string `json:"file_sha256"`
		Axe      int    `json:"accessibility"`
		External int    `json:"external_requests"`
	}
	raw, _ := os.ReadFile(result)
	if json.Unmarshal(raw, &observed) != nil || runErr != nil || observed.Phase != "complete" || !observed.Offered || !observed.Outside || !observed.Mailed ||
		!observed.Listed || observed.Passcode || observed.SHA256 != secure.Digest(content) || observed.Axe != 3 || observed.External != 0 {
		t.Fatalf("native form mail proof failed at %q (%v), protected log %s", observed.Phase, runErr, filepath.Base(private))
	}
	if messages := relay.messages(t); len(messages) != 1 || messages[0].to[0] != "ana@partner.example" {
		t.Fatalf("the relay kept %d messages", len(messages))
	}
	// The database saw what the screens claimed: one form, emailed, with one
	// submission whose workflow started.
	list, err := service.DB.Forms(ctx, owner)
	if err != nil || len(list) != 1 || list[0].Mail == nil || list[0].Mail.State != "sent" || list[0].Mail.Address != "ana@partner.example" || list[0].Submissions != 1 {
		t.Fatalf("the owner's forms: %+v %v", list, err)
	}
}

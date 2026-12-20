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

// TestFormFileRequestNativeBrowser: a secure form with no questions is a file
// request. In a real browser the owner publishes one with room for three
// submissions; a submitter with no account drops several files on the page
// at once (and later chooses them).
// A wrong type is refused before anything is sent; of four files, three
// arrive and the page says which; sending those three again replays their
// receipts, and PostgreSQL holds exactly three submissions, each the exact
// bytes chosen.
func TestFormFileRequestNativeBrowser(t *testing.T) {
	service, scope, _, _ := browserAPI(t, 10*time.Minute)
	ctx, cancel := context.WithTimeout(t.Context(), 150*time.Second)
	defer cancel()
	private, err := os.MkdirTemp("../../.private", "freightctl-browser-form-files-")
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

	credential := filepath.Join(private, "owner.credential")
	if err = secure.WriteToken(credential); err != nil {
		t.Fatal(err)
	}
	secret, err := secure.ReadSecret(credential, 64)
	if err != nil {
		t.Fatal(err)
	}
	command := store.AccountCommand{Operation: "create", ID: secure.NewID(), CredentialHash: secure.Digest(secret.Bytes),
		Policy: &store.AccountPolicy{Label: "file request owner", Root: "/", Permissions: []string{"list", "read", "workflow_approve", "workflow_execute", "workflow_manage", "write"}}}
	secret.Close()
	if _, err = service.DB.ChangeAccount(ctx, scope, "create-file-request-owner", command); err != nil {
		t.Fatal(err)
	}
	owner := store.Scope{Tenant: scope.Tenant, Partner: scope.Partner, TokenHash: command.CredentialHash}
	if _, err = service.PathCommand(ctx, owner, "file-request-inbox", store.PathCommand{Operation: "mkdir", Path: "/requests"}); err != nil {
		t.Fatal(err)
	}
	flows := &workflow.Service{Custody: service}
	name := "Review a requested file"
	draft, err := flows.Draft(ctx, owner, "file-request-workflow", workflow.DraftRequest{Definition: workflow.Definition{Schema: 2, Name: name, Steps: []workflow.Step{},
		Program: &workflow.Program{Nodes: []workflow.ProgramNode{{Kind: "keep_local", Reason: "local_review_required"}}}}})
	if err != nil {
		t.Fatal(err)
	}
	var w store.Configuration
	if err = json.Unmarshal(draft.Resource, &w); err != nil {
		t.Fatal(err)
	}
	if decided, err := flows.Decide(ctx, owner, w.ID, w.Version, "file-request-approve", "approve", workflow.Decision{Hash: w.Hash, Revision: w.Revision}); err != nil || json.Unmarshal(decided.Resource, &w) != nil {
		t.Fatal(err)
	}
	var uploads []string
	digests := map[string]bool{}
	for _, n := range []string{"a.csv", "b.csv", "c.csv", "d.csv"} {
		path := filepath.Join(private, n)
		content := []byte("statement," + n + "\n" + strings.Repeat(n+",0\n", 512))
		if err = os.WriteFile(path, content, 0o600); err != nil {
			t.Fatal(err)
		}
		uploads = append(uploads, path)
		if n != "d.csv" {
			digests[secure.Digest(content)] = true
		}
	}
	wrong := filepath.Join(private, "notes.txt")
	if err = os.WriteFile(wrong, []byte("not a statement\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	config, result := filepath.Join(private, "config.json"), filepath.Join(private, "result.json")
	wire, _ := json.Marshal(map[string]any{"origin": server.URL, "certificate_der": base64.StdEncoding.EncodeToString(server.Certificate().Raw),
		"tenant": scope.Tenant, "partner": scope.Partner, "owner_credential": credential, "workflow_id": w.ID, "workflow_version": w.Version, "workflow_name": name,
		"private": private, "uploads": uploads, "wrong": wrong, "result": result})
	if err = os.WriteFile(config, wire, 0o600); err != nil {
		t.Fatal(err)
	}
	log, err := os.OpenFile(filepath.Join(private, "browser.log"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	child := exec.CommandContext(ctx, "node", "../../scripts/form-files-browser.mjs", config)
	child.Cancel = func() error { return child.Process.Signal(os.Interrupt) }
	child.WaitDelay = 5 * time.Second
	child.Stdout, child.Stderr = log, log
	runErr := child.Run()
	var observed struct {
		Phase       string `json:"phase"`
		NoQuestions bool   `json:"no_questions"`
		WrongType   bool   `json:"wrong_type_refused"`
		Dropped     bool   `json:"dropped"`
		Partial     bool   `json:"partial_reported"`
		Replayed    bool   `json:"replayed"`
		Receipts    int    `json:"receipts"`
		OwnerCount  bool   `json:"owner_count"`
		Axe         int    `json:"accessibility"`
		External    int    `json:"external_requests"`
	}
	raw, _ := os.ReadFile(result)
	if json.Unmarshal(raw, &observed) != nil || runErr != nil || observed.Phase != "complete" || !observed.NoQuestions || !observed.WrongType || !observed.Dropped || !observed.Partial ||
		!observed.Replayed || observed.Receipts != 3 || !observed.OwnerCount || observed.Axe != 2 || observed.External != 0 {
		t.Fatalf("native file request proof failed at %q (%v), protected log %s", observed.Phase, runErr, filepath.Base(private))
	}
	// PostgreSQL holds exactly three submissions, each the exact bytes of a,
	// b and c, and none of d or the wrong file.
	forms, err := service.DB.Forms(ctx, owner)
	if err != nil || len(forms) != 1 || len(forms[0].Fields) != 0 || forms[0].Submissions != 3 {
		t.Fatalf("the owner's forms: %+v %v", forms, err)
	}
	_, list, err := service.DB.FormSubmissions(ctx, owner, forms[0].ID, 0, 50)
	if err != nil || len(list) != 3 {
		t.Fatalf("submissions: %d %v", len(list), err)
	}
	for _, s := range list {
		if !digests[s.FileSHA256] {
			t.Fatalf("submission %d holds unexpected bytes %s", s.Ordinal, s.FileSHA256)
		}
		delete(digests, s.FileSHA256)
	}
}

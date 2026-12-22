//go:build integration && sharebrowser

package api

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/audit"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/ctlplne/freightctl/internal/workflow"
)

// TestFormUploadNativeBrowser runs scripts/form-upload-browser.mjs: a file of
// 24 MiB sent through a form link survives a cut line and a closed page, and
// what had arrived is not sent again.
func TestFormUploadNativeBrowser(t *testing.T) {
	service, scope, _, _ := browserAPI(t, 10*time.Minute)
	service.MaxFile, service.MaxStored = 64<<20, 256<<20
	ctx, cancel := context.WithTimeout(t.Context(), 240*time.Second)
	defer cancel()
	private, err := os.MkdirTemp("../../.private", "freightctl-browser-form-upload-")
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
	// Pieces take a moment, as on a real line, so that it can be cut between
	// them; their bytes are counted.
	var pieces, sent, whole atomic.Int64
	handler := NewWithOptions(service, &audit.Service{DB: service.DB}, Options{BrowserSessionLifetime: 10 * time.Minute})
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodPatch:
			time.Sleep(700 * time.Millisecond)
			pieces.Add(1)
			sent.Add(r.ContentLength)
		case http.MethodPut:
			whole.Add(1)
		}
		handler.ServeHTTP(w, r)
	}))
	server.TLS = tlsConfig
	server.Config.ReadHeaderTimeout = 5 * time.Second
	server.StartTLS()
	defer server.Close()

	if _, err = service.PathCommand(ctx, scope, "inbox", store.PathCommand{Operation: "mkdir", Path: "/forms"}); err != nil {
		t.Fatal(err)
	}
	flows := &workflow.Service{Custody: service}
	draft, err := flows.Draft(ctx, scope, "workflow", workflow.DraftRequest{Definition: workflow.Definition{Schema: 2, Name: "Review files", Steps: []workflow.Step{},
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
	form, err := service.DB.PublishForm(ctx, scope, "publish", store.FormInput{Title: "Large files", Fields: []store.FormField{}, Inbox: "/forms", MaxBytes: 64 << 20, Extensions: []string{".csv"},
		Workflow: store.FormWorkflow{ID: w.ID, Version: w.Version, Hash: w.Hash}, MaxSubmissions: 5, ExpiresInSeconds: 86400})
	if err != nil {
		t.Fatal(err)
	}
	const size = 24 << 20
	content := bytes.Repeat([]byte("0001,1200.00,freightctl!\n"), size/25+1)[:size]
	config, _ := json.Marshal(map[string]any{"origin": server.URL, "certificate_der": base64.StdEncoding.EncodeToString(server.Certificate().Raw),
		"private": private, "link_file": in("link.txt"), "file": in("large.csv"), "result": in("result.json")})
	for name, data := range map[string][]byte{
		"large.csv":   content,
		"link.txt":    []byte(server.URL + "/#form=" + scope.Tenant + "/" + scope.Partner + "/" + form.Form.ID + "/" + form.Secret),
		"config.json": config,
	} {
		if err = os.WriteFile(in(name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	log, err := os.OpenFile(in("browser.log"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	child := exec.CommandContext(ctx, "node", "../../scripts/form-upload-browser.mjs", in("config.json"))
	child.Cancel = func() error { return child.Process.Signal(os.Interrupt) }
	child.WaitDelay = 5 * time.Second
	child.Stdout, child.Stderr = log, log
	runErr := child.Run()
	var observed struct {
		Phase      string `json:"phase"`
		Browser    string `json:"browser"`
		Node       string `json:"node"`
		Recovered  bool   `json:"recovered"`
		Remembered bool   `json:"remembered"`
		Private    bool   `json:"private_storage"`
		Axe        int    `json:"accessibility"`
		External   int    `json:"external_requests"`
	}
	raw, _ := os.ReadFile(in("result.json"))
	if runErr != nil || json.Unmarshal(raw, &observed) != nil || observed.Phase != "complete" || !observed.Recovered || !observed.Remembered || !observed.Private || observed.Axe != 1 || observed.External != 0 {
		t.Fatalf("native form upload proof failed at %q (%v), protected log %s", observed.Phase, runErr, filepath.Base(private))
	}
	// One submission, one run, the exact bytes, and little sent twice: at most
	// the pieces that were on their way when the line was cut.
	_, list, err := service.DB.FormSubmissions(ctx, scope, form.Form.ID, 0, 10)
	if err != nil || len(list) != 1 || list[0].State != "started" {
		t.Fatal(list, err)
	}
	_, stored, err := service.Download(ctx, scope, list[0].FileID)
	if err != nil {
		t.Fatal(err)
	}
	defer stored.Close()
	if got, err := io.ReadAll(stored); err != nil || !bytes.Equal(got, content) {
		t.Fatal("the stored file differs", len(got), err)
	}
	if whole.Load() != 0 || pieces.Load() < 5 || sent.Load() > size+16<<20 {
		t.Fatal(pieces.Load(), "pieces with", sent.Load(), "bytes for a file of", size)
	}
	t.Logf("sandboxed %s, Node %s: %d MiB arrived in %d pieces (%d MiB sent) across a cut line and a closed page", observed.Browser, observed.Node, size>>20, pieces.Load(), sent.Load()>>20)
}

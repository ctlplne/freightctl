//go:build integration && sharebrowser && securemailpeer && (linux || darwin)

package api

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/audit"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/notify"
	"github.com/ctlplne/freightctl/internal/store"
)

// TestPackageMailNativeBrowser: in a real browser a sender has freightctl
// email a guest package link from the Guest packages form (only the
// configured domain is offered); the named approver approves the exact list
// in their own browser; the recipient opens the link from the spooled email
// in a fresh browser, types the passcode the sender passes on separately and
// downloads the exact bytes.
func TestPackageMailNativeBrowser(t *testing.T) {
	service, scope, _, _ := browserAPI(t, 10*time.Minute)
	ctx, cancel := context.WithTimeout(t.Context(), 150*time.Second)
	defer cancel()
	private, err := os.MkdirTemp("../../.private", "freightctl-browser-package-mail-")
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
	account := func(name string, permissions ...string) (string, string, store.Scope) {
		t.Helper()
		credential := filepath.Join(private, name+".credential")
		if err := secure.WriteToken(credential); err != nil {
			t.Fatal(err)
		}
		secret, err := secure.ReadSecret(credential, 64)
		if err != nil {
			t.Fatal(err)
		}
		command := store.AccountCommand{Operation: "create", ID: secure.NewID(), CredentialHash: secure.Digest(secret.Bytes), Policy: &store.AccountPolicy{Label: "mail " + name, Root: "/", Permissions: permissions}}
		secret.Close()
		if _, err = service.DB.ChangeAccount(ctx, scope, "create-mail-"+name, command); err != nil {
			t.Fatal(err)
		}
		return command.ID, credential, store.Scope{Tenant: scope.Tenant, Partner: scope.Partner, TokenHash: command.CredentialHash}
	}
	_, senderCredential, senderScope := account("sender", "read", "write", "list", "deliver")
	approverID, approverCredential, _ := account("approver", "read", "list", "inspect", "workflow_approve")
	content := make([]byte, 1<<20+3)
	secure.FillRandom(content)
	file, _, err := service.Accept(ctx, senderScope, "browser-mail-package-file", int64(len(content)), secure.Digest(content), bytes.NewReader(content))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = service.PathCommand(ctx, senderScope, "browser-mail-package-publish", store.PathCommand{Operation: "publish", Path: "/freight.bin", FileID: file.ID}); err != nil {
		t.Fatal(err)
	}
	config, result := filepath.Join(private, "config.json"), filepath.Join(private, "result.json")
	wire, _ := json.Marshal(map[string]any{"origin": server.URL, "certificate_der": base64.StdEncoding.EncodeToString(server.Certificate().Raw),
		"tenant": scope.Tenant, "partner": scope.Partner, "sender_credential": senderCredential, "approver_credential": approverCredential,
		"approver_id": approverID, "spool": filepath.Join(private, "relay", "spool"), "result": result,
		"file": map[string]any{"id": file.ID, "sha256": file.SHA256, "size": file.Size, "name": "freight.bin"}})
	if err = os.WriteFile(config, wire, 0o600); err != nil {
		t.Fatal(err)
	}
	log, err := os.OpenFile(filepath.Join(private, "browser.log"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	child := exec.CommandContext(ctx, "node", "../../scripts/package-mail-browser.mjs", config)
	child.Cancel = func() error { return child.Process.Signal(os.Interrupt) }
	child.WaitDelay = 5 * time.Second
	child.Stdout, child.Stderr = log, log
	runErr := child.Run()
	var observed struct {
		Phase      string `json:"phase"`
		Offered    bool   `json:"offered"`
		Outside    bool   `json:"outside_refused"`
		Mailed     bool   `json:"mailed"`
		Passcode   bool   `json:"passcode_in_email"`
		Approved   bool   `json:"approved"`
		Downloaded bool   `json:"downloaded"`
		Axe        int    `json:"accessibility"`
		External   int    `json:"external_requests"`
	}
	raw, _ := os.ReadFile(result)
	if json.Unmarshal(raw, &observed) != nil || runErr != nil || observed.Phase != "complete" || !observed.Offered || !observed.Outside || !observed.Mailed ||
		observed.Passcode || !observed.Approved || !observed.Downloaded || observed.Axe != 2 || observed.External != 0 {
		t.Fatalf("native package mail proof failed at %q (%v), protected log %s", observed.Phase, runErr, filepath.Base(private))
	}
	if messages := relay.messages(t); len(messages) != 1 || messages[0].to[0] != "ana@partner.example" {
		t.Fatalf("the relay kept %d messages", len(messages))
	}
}

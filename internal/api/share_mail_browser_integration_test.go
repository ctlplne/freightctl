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

// TestShareMailNativeBrowserEmailsTheLink: in a real browser the creator
// asks freightctl to email a share link from the Share links form. The form
// offers only the configured domain, the email goes through the stock relay,
// and a recipient who opens the link from that email (a fresh browser with
// no account) downloads the exact bytes with the passcode the creator passes
// on separately.
func TestShareMailNativeBrowserEmailsTheLink(t *testing.T) {
	service, scope, _, _ := browserAPI(t, 10*time.Minute)
	ctx, cancel := context.WithTimeout(t.Context(), 150*time.Second)
	defer cancel()
	private, err := os.MkdirTemp("../../.private", "freightctl-browser-share-mail-")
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
	// The links in the email point at this server, so it starts first.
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

	credential := filepath.Join(private, "creator.credential")
	if err = secure.WriteToken(credential); err != nil {
		t.Fatal(err)
	}
	secret, err := secure.ReadSecret(credential, 64)
	if err != nil {
		t.Fatal(err)
	}
	creator := store.AccountCommand{Operation: "create", ID: secure.NewID(), CredentialHash: secure.Digest(secret.Bytes), Policy: &store.AccountPolicy{Label: "mail creator", Root: "/",
		Permissions: []string{"read", "write", "list", "deliver"}}}
	secret.Close()
	if _, err = service.DB.ChangeAccount(ctx, scope, "create-mail-creator", creator); err != nil {
		t.Fatal(err)
	}
	creatorScope := store.Scope{Tenant: scope.Tenant, Partner: scope.Partner, TokenHash: creator.CredentialHash}
	content := make([]byte, 1<<20+5)
	secure.FillRandom(content)
	file, _, err := service.Accept(ctx, creatorScope, "browser-mail-file", int64(len(content)), secure.Digest(content), bytes.NewReader(content))
	if err != nil {
		t.Fatal(err)
	}
	config, result := filepath.Join(private, "config.json"), filepath.Join(private, "result.json")
	wire, _ := json.Marshal(map[string]any{"origin": server.URL, "certificate_der": base64.StdEncoding.EncodeToString(server.Certificate().Raw),
		"tenant": scope.Tenant, "partner": scope.Partner, "credential": credential, "result": result, "spool": filepath.Join(private, "relay", "spool"),
		"file_id": file.ID, "file_sha256": file.SHA256, "file_size": file.Size})
	if err = os.WriteFile(config, wire, 0o600); err != nil {
		t.Fatal(err)
	}
	log, err := os.OpenFile(filepath.Join(private, "browser.log"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	child := exec.CommandContext(ctx, "node", "../../scripts/share-mail-browser.mjs", config)
	child.Cancel = func() error { return child.Process.Signal(os.Interrupt) }
	child.WaitDelay = 5 * time.Second
	child.Stdout, child.Stderr = log, log
	runErr := child.Run()
	var observed struct {
		Phase      string `json:"phase"`
		Offered    bool   `json:"offered"`
		Outside    bool   `json:"outside_refused"`
		Mailed     bool   `json:"mailed"`
		Downloaded bool   `json:"downloaded"`
		Passcode   bool   `json:"passcode_in_email"`
		Axe        int    `json:"accessibility"`
		External   int    `json:"external_requests"`
	}
	raw, _ := os.ReadFile(result)
	if json.Unmarshal(raw, &observed) != nil || runErr != nil || observed.Phase != "complete" || !observed.Offered || !observed.Outside || !observed.Mailed ||
		!observed.Downloaded || observed.Passcode || observed.Axe != 2 || observed.External != 0 {
		t.Fatalf("native share mail proof failed at %q (%v), protected log %s", observed.Phase, runErr, filepath.Base(private))
	}
	messages := relay.messages(t)
	if len(messages) != 1 || messages[0].to[0] != "ana@partner.example" {
		t.Fatalf("the relay kept %d messages", len(messages))
	}
	list, err := service.DB.Shares(ctx, creatorScope)
	if err != nil || len(list) != 1 || list[0].Mail == nil || list[0].Mail.State != "sent" || list[0].Downloads != 1 {
		t.Fatal("the mailed link", list, err)
	}
}

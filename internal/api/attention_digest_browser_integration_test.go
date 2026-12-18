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
)

// TestAttentionDigestNativeBrowserListsAndStops serves the embedded UI from
// the real HTTPS API on real PostgreSQL and drives it with a real sandboxed
// Chromium-family browser: the signed-in manager's Attention tab lists the
// digest that mails its list, and stopping it (after one cancelled
// confirmation) revokes exactly that digest, by that manager, in
// PostgreSQL.
func TestAttentionDigestNativeBrowserListsAndStops(t *testing.T) {
	service, scope, _, _ := browserAPI(t, 10*time.Minute)
	ctx, cancel := context.WithTimeout(t.Context(), 150*time.Second)
	defer cancel()
	private, err := os.MkdirTemp("../../.private", "freightctl-browser-digest-")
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
	credential := filepath.Join(private, "manager.credential")
	if err = secure.WriteToken(credential); err != nil {
		t.Fatal(err)
	}
	token, err := secure.ReadSecret(credential, 64)
	if err != nil {
		t.Fatal(err)
	}
	managerID := secure.NewID()
	manager := store.Scope{Tenant: scope.Tenant, Partner: scope.Partner, TokenHash: secure.Digest(token.Bytes)}
	if _, err = service.DB.ChangeAccount(ctx, scope, "digest-manager", store.AccountCommand{Operation: "create", ID: managerID, CredentialHash: secure.Digest(token.Bytes),
		Policy: &store.AccountPolicy{Label: "Digest manager", Root: "/", Permissions: []string{"admin", "accounts_manage", "read", "write", "list"}}}); err != nil {
		t.Fatal(err)
	}
	token.Close()
	mail := &store.NotificationMail{Address: "127.0.0.1:2525", ServerName: "relay.freightctl.test", CAReference: "/etc/freightctl/relay-ca.pem", CASHA256: strings.Repeat("d", 64),
		From: "freightctl@corp.example", To: "ops@partner.example"}
	d, err := service.DB.CreateAttentionDigest(ctx, manager, store.AttentionDigestInput{ID: secure.NewID(), Mail: mail, HorizonSeconds: 86400, EverySeconds: 14400})
	if err != nil {
		t.Fatal(err)
	}
	// A second digest names the only sections it mails; the row says so.
	certs := *mail
	certs.To = "certs@partner.example"
	if _, err = service.DB.CreateAttentionDigest(ctx, manager, store.AttentionDigestInput{ID: secure.NewID(), Mail: &certs, HorizonSeconds: 604800, EverySeconds: 86400,
		Sections: []string{"partner_certificate_expiry", "held_files"}}); err != nil {
		t.Fatal(err)
	}
	config, result := filepath.Join(private, "config.json"), filepath.Join(private, "result.json")
	// The walk also makes a third digest through the form, with the
	// operator's relay values typed in as an administrator would.
	relay := map[string]string{"address": "127.0.0.1:2526", "server_name": "relay.freightctl.test", "ca_reference": "/etc/freightctl/relay-ca.pem", "ca_sha256": strings.Repeat("E", 64)}
	wire, _ := json.Marshal(map[string]any{"origin": server.URL, "certificate_der": base64.StdEncoding.EncodeToString(server.Certificate().Raw),
		"tenant": scope.Tenant, "partner": scope.Partner, "credential": credential, "result": result, "relay": relay})
	if err = os.WriteFile(config, wire, 0o600); err != nil {
		t.Fatal(err)
	}
	log, err := os.OpenFile(filepath.Join(private, "browser.log"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	child := exec.CommandContext(ctx, "node", "../../scripts/attention-digest-browser.mjs", config)
	child.Cancel = func() error { return child.Process.Signal(os.Interrupt) }
	child.WaitDelay = 5 * time.Second
	child.Stdout, child.Stderr = log, log
	runErr := child.Run()
	var observed struct {
		Phase    string `json:"phase"`
		Browser  string `json:"browser"`
		Node     string `json:"node"`
		Listed   bool   `json:"listed"`
		Sections bool   `json:"sections"`
		Stopped  bool   `json:"stopped"`
		Made     bool   `json:"made"`
		Axe      int    `json:"accessibility"`
		External int    `json:"external_requests"`
	}
	raw, _ := os.ReadFile(result)
	if json.Unmarshal(raw, &observed) != nil || runErr != nil || observed.Phase != "complete" || !observed.Listed || !observed.Sections || !observed.Stopped || !observed.Made || observed.Axe != 2 || observed.External != 0 {
		t.Fatalf("native digest proof failed at %q (%v), protected log %s", observed.Phase, runErr, filepath.Base(private))
	}
	tx, err := service.DB.Begin(ctx, manager)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Tx.Rollback(ctx)
	var state, by string
	if err = tx.Tx.QueryRow(ctx, `SELECT d.state,e.actor_id::text FROM attention_digests d JOIN events e ON (e.tenant_id,e.partner_id,e.event_id)=(d.tenant_id,d.partner_id,d.revoked_event_id) WHERE d.digest_id=$1`, d.ID).Scan(&state, &by); err != nil || state != "revoked" || by != managerID {
		t.Fatal("the digest after the walk", state, by, err)
	}
	// The form made exactly the digest it showed, owned and created by the
	// signed-in manager, with the relay values typed in (the pin in lower
	// case) and the two chosen sections in the list's order.
	var to, owner, creator, mailSHA string
	var every, horizon int
	var sections []string
	if err = tx.Tx.QueryRow(ctx, `SELECT d.mail->>'to',d.owner_actor_id::text,e.actor_id::text,d.mail_sha256,d.every_seconds,d.horizon_seconds,d.sections
		FROM attention_digests d JOIN events e ON (e.tenant_id,e.partner_id,e.event_id)=(d.tenant_id,d.partner_id,d.created_event_id)
		WHERE d.mail->>'to'='relay-ops@partner.example' AND d.state='active'`).Scan(&to, &owner, &creator, &mailSHA, &every, &horizon, &sections); err != nil {
		t.Fatal("the digest the form made", err)
	}
	typed, _ := json.Marshal(store.NotificationMail{Address: relay["address"], ServerName: relay["server_name"], CAReference: relay["ca_reference"],
		CASHA256: strings.ToLower(relay["ca_sha256"]), From: "freightctl@corp.example", To: "relay-ops@partner.example"})
	if owner != managerID || creator != managerID || mailSHA != secure.Digest(typed) || every != 43200 || horizon != 259200 || strings.Join(sections, ",") != "delivery_attention,held_files" {
		t.Fatal("the form made another digest", owner, creator, every, horizon, sections, mailSHA == secure.Digest(typed))
	}
	t.Logf("sandboxed %s, Node %s: the Attention tab listed the digest mailing the manager's list, a cancelled confirmation kept it, Stop mailing revoked exactly it, and the form made a third digest with two sections; %d axe checks",
		observed.Browser, observed.Node, observed.Axe)
}

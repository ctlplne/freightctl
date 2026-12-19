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
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/audit"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
)

// TestPartnerConfigurationNativeBrowserPlansRefusesStaleAndApplies serves
// the embedded UI from the real HTTPS API on real PostgreSQL and drives it
// with a real sandboxed Chromium-family browser: a bad file is refused with
// its reason, a plan made stale by another session is refused, the new
// plan is applied and the partner then matches the file. PostgreSQL must
// agree on the folders, template and branding.
func TestPartnerConfigurationNativeBrowserPlansRefusesStaleAndApplies(t *testing.T) {
	service, scope, _, _ := browserAPI(t, 10*time.Minute)
	ctx, cancel := context.WithTimeout(t.Context(), 150*time.Second)
	defer cancel()
	private, err := os.MkdirTemp("../../.private", "freightctl-browser-config-")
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
	manager := store.Scope{Tenant: scope.Tenant, Partner: scope.Partner, TokenHash: secure.Digest(token.Bytes)}
	if _, err = service.DB.ChangeAccount(ctx, scope, "config-manager", store.AccountCommand{Operation: "create", ID: secure.NewID(), CredentialHash: manager.TokenHash,
		Policy: &store.AccountPolicy{Label: "configuration manager", Root: "/", Permissions: []string{"admin", "accounts_manage", "read", "write", "list", "manage_paths"}}}); err != nil {
		t.Fatal(err)
	}
	token.Close()
	templateID, groupID := secure.NewID(), secure.NewID()
	config, result := filepath.Join(private, "config.json"), filepath.Join(private, "result.json")
	wire, _ := json.Marshal(map[string]any{"origin": server.URL, "certificate_der": base64.StdEncoding.EncodeToString(server.Certificate().Raw),
		"tenant": scope.Tenant, "partner": scope.Partner, "credential": credential, "template_id": templateID, "group_id": groupID, "result": result})
	if err = os.WriteFile(config, wire, 0o600); err != nil {
		t.Fatal(err)
	}
	log, err := os.OpenFile(filepath.Join(private, "browser.log"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	child := exec.CommandContext(ctx, "node", "../../scripts/partner-config-browser.mjs", config)
	child.Cancel = func() error { return child.Process.Signal(os.Interrupt) }
	child.WaitDelay = 5 * time.Second
	child.Stdout, child.Stderr = log, log
	runErr := child.Run()
	var observed struct {
		Phase    string `json:"phase"`
		Browser  string `json:"browser"`
		Node     string `json:"node"`
		Invalid  bool   `json:"invalid_refused"`
		Stale    bool   `json:"stale_refused"`
		Applied  int    `json:"applied"`
		Matched  bool   `json:"matched"`
		Axe      int    `json:"accessibility"`
		External int    `json:"external_requests"`
	}
	raw, _ := os.ReadFile(result)
	if json.Unmarshal(raw, &observed) != nil || runErr != nil || observed.Phase != "complete" || !observed.Invalid || !observed.Stale || observed.Applied != 6 || !observed.Matched ||
		observed.Axe != 2 || observed.External != 0 {
		t.Fatalf("native partner configuration proof failed at %q (%v), protected log %s", observed.Phase, runErr, filepath.Base(private))
	}
	for path, mode := range map[string]uint32{"/config-demo": 0o750, "/config-demo/inbox": 0o770} {
		if e, err := service.StatPath(ctx, manager, path); err != nil || e.Kind != "dir" || e.Mode != mode {
			t.Fatal(path, err, e)
		}
	}
	templates, err := service.DB.AccountTemplates(ctx, manager)
	if err != nil || len(templates) != 1 || templates[0].ID != templateID || templates[0].Root != "/config-demo/inbox" || templates[0].Revision != 1 {
		t.Fatal("template", err, templates)
	}
	if rule, _, err := service.DB.AccountInactivity(ctx, manager, 0); err != nil || rule.InactiveDays == nil || *rule.InactiveDays != 90 || rule.Revision != 1 {
		t.Fatal("unused-accounts rule", err, rule)
	}
	if b, err := service.DB.Branding(ctx, manager); err != nil || b.DisplayName != "Demo Partner" || b.Revision != 1 {
		t.Fatal("branding", err, b)
	}
	if rule, _, err := service.DB.AccountGroupInactivity(ctx, manager, groupID, 0); err != nil || rule.InactiveDays == nil || *rule.InactiveDays != 30 || rule.Revision != 1 {
		t.Fatal("the group's unused-accounts rule", err, rule)
	}
	t.Logf("sandboxed %s, Node %s: a bad mode was refused with its reason; a plan made stale by another session was refused; the new plan's 6 changes (a group and its own unused-accounts rule, folders, template, unused-accounts rule, branding) were applied and the partner then matched the file; %d axe checks",
		observed.Browser, observed.Node, observed.Axe)
}

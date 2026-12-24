//go:build integration && sharebrowser && (linux || darwin)

package api

import (
	"bytes"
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
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
)

// TestPartnerStorageNativeBrowser serves the embedded UI from the real HTTPS
// API on real PostgreSQL and drives it with a real sandboxed
// Chromium-family browser: a tenant administrator sees what each partner
// stores, limits one although the first answer is lost, hears of somebody
// else's change, and takes the limit away.
func TestPartnerStorageNativeBrowser(t *testing.T) {
	service, scope, manager, _, references := browserAPIWithReferences(t, 10*time.Minute)
	ctx, cancel := context.WithTimeout(t.Context(), 150*time.Second)
	defer cancel()
	private, err := os.MkdirTemp("../../.private", "freightctl-browser-storage-")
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
	identity, err := service.DB.Identity(ctx, scope)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = store.AdministerTenant(ctx, references.Admin, scope.Tenant, scope.Partner, "grant", store.TenantAdminCommand{Operation: "grant", Actor: identity.Actor, ExpectedAuthority: identity.AuthorityRevision}); err != nil {
		t.Fatal(err)
	}
	c := store.PartnerCommand{ExpectedAuthority: identity.AuthorityRevision, ExpectedTenant: 1, Partner: secure.NewID(), Admin: secure.NewID(), Label: "Payroll", AdminLabel: "Its administrator",
		Credential: secure.Digest([]byte(secure.NewID())), Permissions: slices.Clone(identity.Permissions)}
	if _, err = service.DB.RegisterPartner(ctx, scope, "enroll", c); err != nil {
		t.Fatal(err)
	}
	body := make([]byte, 200000)
	if _, _, err = service.Accept(ctx, store.Scope{Tenant: scope.Tenant, Partner: c.Partner, TokenHash: c.Credential}, "payroll", int64(len(body)), secure.Digest(body), bytes.NewReader(body)); err != nil {
		t.Fatal(err)
	}
	credential := filepath.Join(private, "manager.credential")
	if err = os.WriteFile(credential, manager.Bytes, 0o600); err != nil {
		t.Fatal(err)
	}
	config, result := filepath.Join(private, "config.json"), filepath.Join(private, "result.json")
	wire, _ := json.Marshal(map[string]any{"origin": server.URL, "certificate_der": base64.StdEncoding.EncodeToString(server.Certificate().Raw),
		"tenant": scope.Tenant, "partner": scope.Partner, "target": c.Partner, "credential": credential, "result": result, "screenshot": os.Getenv("FREIGHTCTL_PARTNER_STORAGE_SCREENSHOT")})
	if err = os.WriteFile(config, wire, 0o600); err != nil {
		t.Fatal(err)
	}
	log, err := os.OpenFile(filepath.Join(private, "browser.log"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	child := exec.CommandContext(ctx, "node", "../../scripts/partner-storage-browser.mjs", config)
	child.Cancel = func() error { return child.Process.Signal(os.Interrupt) }
	child.WaitDelay = 5 * time.Second
	child.Stdout, child.Stderr = log, log
	runErr := child.Run()
	var observed struct {
		Phase    string `json:"phase"`
		Browser  string `json:"browser"`
		Node     string `json:"node"`
		Listed   bool   `json:"listed"`
		Lost     bool   `json:"lost_answer"`
		Conflict bool   `json:"conflict"`
		Warned   bool   `json:"warned"`
		Removed  bool   `json:"removed"`
		Ruled    bool   `json:"ruled"`
		Axe      int    `json:"accessibility"`
		External int    `json:"external_requests"`
	}
	raw, _ := os.ReadFile(result)
	if json.Unmarshal(raw, &observed) != nil || runErr != nil || observed.Phase != "complete" || !observed.Listed || !observed.Lost || !observed.Conflict || !observed.Warned || !observed.Removed || !observed.Ruled ||
		observed.Axe != 4 || observed.External != 0 {
		t.Fatalf("native partner storage proof failed at %q (%v), protected log %s", observed.Phase, runErr, filepath.Base(private))
	}
	// Five decisions about Payroll and no sixth from the answer that was lost,
	// and one about every partner.
	rule, entries, _, err := service.DB.PartnerStorageLimits(ctx, scope, "", 100)
	if err != nil {
		t.Fatal(err)
	}
	if rule == nil || rule.Revision != 1 || rule.MaxBytes == nil || *rule.MaxBytes != 210000 || rule.MaxObjects == nil || *rule.MaxObjects != 9 || rule.SetBy != identity.Actor {
		t.Fatalf("%+v", rule)
	}
	for _, e := range entries {
		if e.ID == c.Partner && (e.Limit == nil || e.Limit.Revision != 5 || e.Limit.MaxBytes == nil || *e.Limit.MaxBytes != 1<<20 || e.Limit.MaxObjects != nil || e.Limit.SetBy != identity.Actor) {
			t.Fatalf("%+v", e.Limit)
		}
	}
	t.Logf("sandboxed %s, Node %s: listed, limited over a lost answer, told of a conflict, warned in Attention, removed, one rule for every partner; %d axe checks", observed.Browser, observed.Node, observed.Axe)
}

//go:build integration && sharebrowser && (linux || darwin)

package api

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/audit"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/jackc/pgx/v5"
)

// TestAccountInactivityNativeBrowserShowsReactivatesAndChangesTheRule
// serves the embedded UI from the real HTTPS API on real PostgreSQL and
// drives it with a real sandboxed Chromium-family browser. A 30-day rule
// has stopped two accounts unused for forty days; the manager sees the rule
// in words, reactivates one account, is warned by a preview before a
// shorter rule, saves a longer one and turns the rule off. PostgreSQL must
// show the reactivation, the two rule revisions and their events, all by
// the signed-in manager.
func TestAccountInactivityNativeBrowserShowsReactivatesAndChangesTheRule(t *testing.T) {
	service, scope, _, _ := browserAPI(t, 10*time.Minute)
	ctx, cancel := context.WithTimeout(t.Context(), 150*time.Second)
	defer cancel()
	private, err := os.MkdirTemp("../../.private", "freightctl-browser-inactivity-")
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
	if _, err = service.DB.ChangeAccount(ctx, scope, "inactivity-manager", store.AccountCommand{Operation: "create", ID: managerID, CredentialHash: secure.Digest(token.Bytes),
		Policy: &store.AccountPolicy{Label: "Inactivity manager", Root: "/", Permissions: []string{"admin", "accounts_manage", "read", "write", "list"}}}); err != nil {
		t.Fatal(err)
	}
	token.Close()
	ids := map[string]string{}
	for _, label := range []string{"Worker", "Dormant", "Idle"} {
		ids[label] = secure.NewID()
		if _, err = service.DB.ChangeAccount(ctx, scope, "inactivity-"+ids[label][:8], store.AccountCommand{Operation: "create", ID: ids[label], CredentialHash: secure.Digest([]byte(label + secure.NewID())),
			Policy: &store.AccountPolicy{Label: label, Root: "/", Permissions: []string{"read", "list"}}}); err != nil {
			t.Fatal(err)
		}
	}
	// A Contractors group, with Dormant in it, for the walk's group rule.
	contractors := secure.NewID()
	if _, err = service.DB.ChangeAccountGroup(ctx, scope, store.AccountGroupCommand{Operation: "create", ID: contractors,
		Group: &store.AccountGroupInput{Label: "Contractors", Members: []string{ids["Dormant"]}}}); err != nil {
		t.Fatal(err)
	}
	// A 30-day rule, then forty days without use for Worker and Dormant,
	// as the fixture database's owner.
	thirty := 30
	if _, err = service.DB.SetAccountInactivity(ctx, scope, store.AccountInactivityCommand{InactiveDays: &thirty}); err != nil {
		t.Fatal(err)
	}
	ref, err := secure.ReadSecret(os.Getenv("FREIGHTCTL_TEST_ADMIN_FILE"), 4096)
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(string(ref.Bytes))
	ref.Close()
	if err != nil {
		t.Fatal("admin reference unreadable")
	}
	u.Path = "/" + service.DB.Pool.Config().ConnConfig.Database
	admin, err := pgx.Connect(ctx, u.String())
	if err != nil {
		t.Fatal("fixture admin connection failed")
	}
	defer admin.Close(ctx)
	aging, err := admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, sql := range []string{`SET LOCAL session_replication_role=replica`,
		`UPDATE account_activity SET last_used_at=last_used_at-interval '40 days' WHERE actor_id IN ('` + ids["Worker"] + `','` + ids["Dormant"] + `','` + ids["Idle"] + `')`,
		`UPDATE account_inactivity_policies SET enabled_at=enabled_at-interval '40 days'`} {
		if _, err = aging.Exec(ctx, sql); err != nil {
			t.Fatal(err)
		}
	}
	if err = aging.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	config, result := filepath.Join(private, "config.json"), filepath.Join(private, "result.json")
	wire, _ := json.Marshal(map[string]any{"origin": server.URL, "certificate_der": base64.StdEncoding.EncodeToString(server.Certificate().Raw),
		"tenant": scope.Tenant, "partner": scope.Partner, "credential": credential, "result": result})
	if err = os.WriteFile(config, wire, 0o600); err != nil {
		t.Fatal(err)
	}
	log, err := os.OpenFile(filepath.Join(private, "browser.log"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	child := exec.CommandContext(ctx, "node", "../../scripts/account-inactivity-browser.mjs", config)
	child.Cancel = func() error { return child.Process.Signal(os.Interrupt) }
	child.WaitDelay = 5 * time.Second
	child.Stdout, child.Stderr = log, log
	runErr := child.Run()
	var observed struct {
		Phase       string `json:"phase"`
		Browser     string `json:"browser"`
		Node        string `json:"node"`
		Shown       bool   `json:"rule_shown"`
		Reactivated bool   `json:"reactivated"`
		Previewed   bool   `json:"previewed"`
		Saved       bool   `json:"saved"`
		Off         bool   `json:"turned_off"`
		Addressed   bool   `json:"address_set"`
		Notices     bool   `json:"notices_changed"`
		Own         bool   `json:"own_address_set"`
		Group       bool   `json:"group_rule_saved"`
		Bulk        bool   `json:"bulk_reactivated"`
		Links       bool   `json:"links_ruled"`
		Axe         int    `json:"accessibility"`
		External    int    `json:"external_requests"`
	}
	raw, _ := os.ReadFile(result)
	if json.Unmarshal(raw, &observed) != nil || runErr != nil || observed.Phase != "complete" || !observed.Shown || !observed.Reactivated || !observed.Previewed || !observed.Saved || !observed.Off ||
		!observed.Addressed || !observed.Notices || !observed.Own || !observed.Group || !observed.Bulk || !observed.Links || observed.Axe != 4 || observed.External != 0 {
		t.Fatalf("native inactivity proof failed at %q (%v), protected log %s", observed.Phase, runErr, filepath.Base(private))
	}
	// The browser gave Contractors its own 14-day rule, as the manager.
	var groupDays, groupRevision int
	var groupBy, groupEvent string
	if err = admin.QueryRow(ctx, `SELECT r.inactive_days,r.revision,r.changed_by::text,e.kind FROM account_group_inactivity_policies r
		JOIN events e ON (e.tenant_id,e.partner_id,e.event_id)=(r.tenant_id,r.partner_id,r.changed_event_id) WHERE r.group_id=$1`, contractors).
		Scan(&groupDays, &groupRevision, &groupBy, &groupEvent); err != nil || groupDays != 14 || groupRevision != 1 || groupBy != managerID || groupEvent != "AccountGroupInactivityChanged" {
		t.Fatal("the group rule after the walk", groupDays, groupRevision, groupBy, groupEvent, err)
	}
	// The link rule: on for 7 days, then 1, then off, each with its event.
	var links string
	if err = admin.QueryRow(ctx, `SELECT string_agg(coalesce(payload->>'grace_days','off'),', ' ORDER BY (payload->>'revision')::int) FROM events WHERE (tenant_id,partner_id,actor_id)=($1,$2,$3) AND kind='LinkGraceChanged'`, scope.Tenant, scope.Partner, managerID).Scan(&links); err != nil || links != "7, 1, off" {
		t.Fatal("the link rule after the walk", links, err)
	}
	// Worker was reactivated by the signed-in manager with its event;
	// Dormant was not. The browser made revisions 2 (60 days) and 3 (off).
	var by, kind string
	if err = admin.QueryRow(ctx, `SELECT a.reactivated_by::text,e.kind FROM account_activity a JOIN events e ON (e.tenant_id,e.partner_id,e.event_id)=(a.tenant_id,a.partner_id,a.reactivated_event_id) WHERE a.actor_id=$1`, ids["Worker"]).Scan(&by, &kind); err != nil || by != managerID || kind != "AccountReactivated" {
		t.Fatal("Worker's reactivation", by, kind, err)
	}
	var dormant *string
	if err = admin.QueryRow(ctx, `SELECT reactivated_by::text FROM account_activity WHERE actor_id=$1`, ids["Dormant"]).Scan(&dormant); err != nil || dormant != nil {
		t.Fatal("Dormant was reactivated", dormant, err)
	}
	// Idle was reactivated from the selection, by the same manager, with
	// its own event; Worker, selected beside it but no longer stopped, has
	// only its one earlier reactivation.
	if err = admin.QueryRow(ctx, `SELECT a.reactivated_by::text,e.kind FROM account_activity a JOIN events e ON (e.tenant_id,e.partner_id,e.event_id)=(a.tenant_id,a.partner_id,a.reactivated_event_id) WHERE a.actor_id=$1`, ids["Idle"]).Scan(&by, &kind); err != nil || by != managerID || kind != "AccountReactivated" {
		t.Fatal("Idle's reactivation", by, kind, err)
	}
	var reactivations int
	if err = admin.QueryRow(ctx, `SELECT count(*) FROM events WHERE kind='AccountReactivated' AND resource_id=$1`, ids["Worker"]).Scan(&reactivations); err != nil || reactivations != 1 {
		t.Fatal("Worker was reactivated again from the selection", reactivations, err)
	}
	var revision int64
	var days *int
	var changedBy string
	if err = admin.QueryRow(ctx, `SELECT revision,inactive_days,changed_by::text FROM account_inactivity_policies WHERE tenant_id=$1 AND partner_id=$2`, scope.Tenant, scope.Partner).Scan(&revision, &days, &changedBy); err != nil || revision != 3 || days != nil || changedBy != managerID {
		t.Fatal("the rule after the walk", revision, days, changedBy, err)
	}
	var history []string
	rows, err := admin.Query(ctx, `SELECT coalesce(payload->>'inactive_days','off')||' by '||CASE WHEN actor_id=$3 THEN 'browser' ELSE 'fixture' END FROM events WHERE tenant_id=$1 AND partner_id=$2 AND kind='AccountInactivityChanged' ORDER BY (payload->>'revision')::int`, scope.Tenant, scope.Partner, managerID)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var h string
		if err = rows.Scan(&h); err != nil {
			t.Fatal(err)
		}
		history = append(history, h)
	}
	rows.Close()
	if strings.Join(history, "; ") != "30 by fixture; 60 by browser; off by browser" {
		t.Fatal("rule history", history)
	}
	// The notice addresses: Worker's set by the manager from its review, the
	// manager's own from Sign-in security, each with its event.
	for who, want := range map[string]string{ids["Worker"]: "worker@partner.example", managerID: "manager@partner.example"} {
		var address, changer, kind string
		if err = admin.QueryRow(ctx, `SELECT n.address,n.changed_by::text,e.kind FROM account_notice_addresses n JOIN events e ON (e.tenant_id,e.partner_id,e.event_id)=(n.tenant_id,n.partner_id,n.changed_event_id) WHERE n.actor_id=$1`, who).
			Scan(&address, &changer, &kind); err != nil || address != want || changer != managerID || kind != "AccountNoticeAddressChanged" {
			t.Fatal("notice address", want, address, changer, kind, err)
		}
	}
	// The settings: on for 14 days, off, on for 7 days, all by the browser,
	// with the relay the form kept, its pin in lower case and no recipient.
	var lead int
	var relay map[string]any
	if err = admin.QueryRow(ctx, `SELECT revision,lead_days,mail,changed_by::text FROM account_notice_settings WHERE tenant_id=$1 AND partner_id=$2`, scope.Tenant, scope.Partner).Scan(&revision, &lead, &relay, &changedBy); err != nil ||
		revision != 3 || lead != 7 || changedBy != managerID || relay["address"] != "127.0.0.1:2525" || relay["ca_sha256"] != strings.Repeat("c", 64) || relay["to"] != "" || relay["from"] != "freightctl@corp.example" || relay["user"] != "" {
		t.Fatal("notice settings after the walk", revision, lead, changedBy, relay, err)
	}
	history = nil
	if rows, err = admin.Query(ctx, `SELECT coalesce(payload->>'lead_days','off')||' by '||CASE WHEN actor_id=$3 THEN 'browser' ELSE 'other' END FROM events WHERE tenant_id=$1 AND partner_id=$2 AND kind='AccountNoticeSettingsChanged' ORDER BY (payload->>'revision')::int`, scope.Tenant, scope.Partner, managerID); err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var h string
		if err = rows.Scan(&h); err != nil {
			t.Fatal(err)
		}
		history = append(history, h)
	}
	rows.Close()
	if strings.Join(history, "; ") != "14 by browser; off by browser; 7 by browser" {
		t.Fatal("notice settings history", history)
	}
	t.Logf("sandboxed %s, Node %s: a 30-day rule stopping three unused accounts was shown in words, one was reactivated from its row and one from a selection that also held an account no longer stopped (left as it was), a 7-day preview warned of one stop and 6 days was refused, 60 days was saved; Worker's notice address was set from its review, stop notices were turned on for 14 days, off, and on for 7 days through the relay the form kept; the rule was turned off and the manager set their own notice address from Sign-in security; %d axe checks",
		observed.Browser, observed.Node, observed.Axe)
}

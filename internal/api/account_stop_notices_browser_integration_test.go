//go:build integration && sharebrowser && (linux || darwin)

package api

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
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

// TestStopNoticesNativeBrowserShowWhatBecameOfEach serves the embedded UI
// from the real HTTPS API on real PostgreSQL and drives it with a real
// sandboxed Chromium-family browser. Twelve accounts the 30-day rule will
// stop in five days carry notice addresses; the worker's store calls
// record one notice sent, one refused, one waiting to retry, one no longer
// needed and eight not yet mailed. The manager reads ten, pages to the
// other two, and sees each outcome in words. The page must change nothing.
func TestStopNoticesNativeBrowserShowWhatBecameOfEach(t *testing.T) {
	service, scope, _, _ := browserAPI(t, 10*time.Minute)
	ctx, cancel := context.WithTimeout(t.Context(), 150*time.Second)
	defer cancel()
	private, err := os.MkdirTemp("../../.private", "freightctl-browser-stop-notices-")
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
	if _, err = service.DB.ChangeAccount(ctx, scope, "stop-notice-manager", store.AccountCommand{Operation: "create", ID: managerID, CredentialHash: secure.Digest(token.Bytes),
		Policy: &store.AccountPolicy{Label: "Notice manager", Root: "/", Permissions: []string{"admin", "accounts_manage", "read", "write", "list"}}}); err != nil {
		t.Fatal(err)
	}
	token.Close()
	ids := map[string]string{}
	labels := []string{"Sent", "Refused", "Unanswered", "Moved"}
	for i := 1; i <= 8; i++ {
		labels = append(labels, fmt.Sprintf("Waiting %d", i))
	}
	for _, label := range labels {
		ids[label] = secure.NewID()
		if _, err = service.DB.ChangeAccount(ctx, scope, "notice-"+ids[label][:8], store.AccountCommand{Operation: "create", ID: ids[label], CredentialHash: secure.Digest([]byte(label + secure.NewID())),
			Policy: &store.AccountPolicy{Label: label, Root: "/", Permissions: []string{"read", "list"}}}); err != nil {
			t.Fatal(err)
		}
	}
	thirty, seven := 30, 7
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
	// Twenty-five days without use: each account stops in five days, inside
	// a seven-day warning window. As the fixture database's owner.
	aging, err := admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, sql := range []string{`SET LOCAL session_replication_role=replica`,
		`UPDATE account_activity SET last_used_at=clock_timestamp()-interval '25 days' WHERE actor_id=ANY($1::uuid[])`,
		`UPDATE account_inactivity_policies SET enabled_at=enabled_at-interval '40 days'`} {
		var args []any
		if strings.Contains(sql, "$1") {
			all := make([]string, 0, len(ids))
			for _, id := range ids {
				all = append(all, id)
			}
			args = append(args, all)
		}
		if _, err = aging.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	if err = aging.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	address := func(label, to string, revision int64) {
		t.Helper()
		if _, err := service.DB.SetAccountNoticeAddress(ctx, scope, store.AccountNoticeCommand{AccountID: ids[label], Address: to, ExpectedRevision: revision}); err != nil {
			t.Fatal(label, err)
		}
	}
	for _, label := range labels[:4] {
		address(label, strings.ToLower(label)+"@partner.example", 0)
	}
	if _, err = service.DB.SetAccountNoticeSettings(ctx, scope, store.AccountNoticeSettingsCommand{LeadDays: &seven, Mail: &store.NotificationMail{Address: "127.0.0.1:2525",
		ServerName: "relay.corp.example", CAReference: "/etc/freightctl/relay-ca.pem", CASHA256: strings.Repeat("c", 64), From: "freightctl@corp.example"}}); err != nil {
		t.Fatal(err)
	}
	if n, err := service.DB.TickAccountStopNotices(ctx, scope); err != nil || n != 4 {
		t.Fatal("first tick", n, err)
	}
	// Moved's address is removed, so its notice is no longer needed; the
	// other three end as the worker would record them.
	address("Moved", "", 1)
	refused, unanswered := "relay_refused", "relay_unanswered"
	ok, no := 250, 550
	retry := time.Now().Add(10 * time.Minute)
	outcomes := map[string]store.AccountStopNoticeOutcome{"Sent": {State: "sent", Status: &ok}, "Refused": {State: "failed", Status: &no, Error: &refused},
		"Unanswered": {State: "queued", Error: &unanswered, RetryAt: &retry}, "Moved": {State: "superseded"}}
	for range 4 {
		j, err := service.DB.ClaimAccountStopNotice(ctx, scope, time.Minute)
		if err != nil || j.Superseded != (j.Label == "Moved") {
			t.Fatalf("claim: %+v %v", j, err)
		}
		if err = service.DB.FinishAccountStopNotice(ctx, scope, j, outcomes[j.Label]); err != nil {
			t.Fatal(j.Label, err)
		}
	}
	for _, label := range labels[4:] {
		address(label, strings.ReplaceAll(strings.ToLower(label), " ", "")+"@partner.example", 0)
	}
	if n, err := service.DB.TickAccountStopNotices(ctx, scope); err != nil || n != 8 {
		t.Fatal("second tick", n, err)
	}
	var before int
	if err = admin.QueryRow(ctx, `SELECT count(*) FROM events WHERE kind LIKE 'AccountStopNotice%' OR kind LIKE 'AccountNotice%'`).Scan(&before); err != nil {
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
	child := exec.CommandContext(ctx, "node", "../../scripts/stop-notices-browser.mjs", config)
	child.Cancel = func() error { return child.Process.Signal(os.Interrupt) }
	child.WaitDelay = 5 * time.Second
	child.Stdout, child.Stderr = log, log
	runErr := child.Run()
	var observed struct {
		Phase     string `json:"phase"`
		Browser   string `json:"browser"`
		Node      string `json:"node"`
		FirstPage int    `json:"first_page"`
		All       int    `json:"all"`
		Outcomes  bool   `json:"outcomes_shown"`
		Axe       int    `json:"accessibility"`
		External  int    `json:"external_requests"`
	}
	raw, _ := os.ReadFile(result)
	if json.Unmarshal(raw, &observed) != nil || runErr != nil || observed.Phase != "complete" || observed.FirstPage != 10 || observed.All != 12 || !observed.Outcomes ||
		observed.Axe != 1 || observed.External != 0 {
		t.Fatalf("native stop-notice proof failed at %q (%v), protected log %s", observed.Phase, runErr, filepath.Base(private))
	}
	var after int
	if err = admin.QueryRow(ctx, `SELECT count(*) FROM events WHERE kind LIKE 'AccountStopNotice%' OR kind LIKE 'AccountNotice%'`).Scan(&after); err != nil || after != before {
		t.Fatal("the page changed notices", before, after, err)
	}
	t.Logf("sandboxed %s, Node %s: ten of twelve stop notices shown newest first, the other two after Show older notices; sent (250), refused (550), retrying, no longer needed and eight waiting each said in words; nothing changed; %d axe check",
		observed.Browser, observed.Node, observed.Axe)
}

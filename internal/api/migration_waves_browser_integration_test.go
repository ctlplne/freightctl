//go:build integration && sharebrowser && (linux || darwin)

package api

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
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

// TestMigrationWavesNativeBrowserList serves the embedded UI from the real
// HTTPS API on real PostgreSQL and drives it with a real sandboxed
// Chromium-family browser: the signed-in account's Migration tab lists its
// 27 waves newest first, 25 to a page, with where each stands (copied, in
// effect, rolled back), and shows the two oldest on request.
func TestMigrationWavesNativeBrowserList(t *testing.T) {
	service, scope, managerCredential, _ := browserAPI(t, 10*time.Minute)
	ctx, cancel := context.WithTimeout(t.Context(), 150*time.Second)
	defer cancel()
	private, err := os.MkdirTemp("../../.private", "freightctl-browser-waves-")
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
	credential := filepath.Join(private, "operator.credential")
	if err = secure.WriteToken(credential); err != nil {
		t.Fatal(err)
	}
	token, err := secure.ReadSecret(credential, 64)
	if err != nil {
		t.Fatal(err)
	}
	operator := store.Scope{Tenant: scope.Tenant, Partner: scope.Partner, TokenHash: secure.Digest(token.Bytes)}
	if _, err = service.DB.ChangeAccount(ctx, scope, "wave-operator", store.AccountCommand{Operation: "create", ID: secure.NewID(), CredentialHash: secure.Digest(token.Bytes),
		Policy: &store.AccountPolicy{Label: "Migration operator", Root: "/", Permissions: []string{"read", "write", "list"}}}); err != nil {
		t.Fatal(err)
	}
	token.Close()
	// 25 plain copies, then one cut over and one rolled back: newest first,
	// the page of 25 ends before the two oldest copies.
	host := "SHA256:" + strings.Repeat("Q", 43)
	record := func(user, target string, copied, refused int, bytes int64) string {
		t.Helper()
		w, err := service.DB.RecordMigrationWave(ctx, operator, store.MigrationWave{ID: secure.NewID(), SourceAddress: "127.0.0.1:2022", SourceUser: user, SourceHost: host,
			SourceRoot: "/", Target: target, ManifestSHA256: secure.Digest([]byte(target)), Copied: copied, Refused: refused, Bytes: bytes})
		if err != nil {
			t.Fatal(err)
		}
		return w.ID
	}
	var newestFirst []string
	for i := 1; i <= 25; i++ {
		target := fmt.Sprintf("/migrated/archive-%02d", i)
		record("archive", target, 1, 0, 10)
		newestFirst = append([]string{target}, newestFirst...)
	}
	// globex was checked first: 101 differences (one name holding a line
	// break), then compared identical at cut-over. Each wave is cut over on
	// its recorded identical cut-over comparison.
	compare := func(wave, target, purpose, report string, at time.Time, identical int, differences []store.MigrationDifference) {
		t.Helper()
		c := store.MigrationComparison{Wave: wave, Purpose: purpose, ReportSHA256: report, Identical: identical, CheckedAt: at}
		for _, d := range differences {
			switch d.Status {
			case "new_at_source":
				c.NewAtSource++
			case "source_changed":
				c.SourceChanged++
			}
		}
		if _, _, err := service.DB.RecordMigrationComparison(ctx, operator, secure.Digest([]byte(target)), c, differences); err != nil {
			t.Fatal(err)
		}
	}
	globex := record("globex", "/migrated/globex", 3, 1, 200)
	differences := []store.MigrationDifference{{Path: "new\nline.csv", Status: "new_at_source"}}
	for i := 1; i <= 99; i++ {
		differences = append(differences, store.MigrationDifference{Path: fmt.Sprintf("new/file-%03d.csv", i), Status: "new_at_source"})
	}
	differences = append(differences, store.MigrationDifference{Path: "reports/a.csv", Status: "source_changed", Source: strings.Repeat("b", 64), Copied: strings.Repeat("a", 64)})
	checked := time.Date(2026, 12, 19, 21, 2, 0, 0, time.UTC)
	compare(globex, "/migrated/globex", "check", strings.Repeat("f", 64), checked, 2, differences)
	compare(globex, "/migrated/globex", "cut_over", strings.Repeat("c", 64), checked.Add(2*time.Minute), 3, nil)
	if _, err = service.DB.CutOverMigrationWave(ctx, operator, globex, strings.Repeat("c", 64)); err != nil {
		t.Fatal(err)
	}
	initech := record("initech", "/migrated/initech", 2, 0, 50)
	compare(initech, "/migrated/initech", "cut_over", strings.Repeat("d", 64), checked, 2, nil)
	if _, err = service.DB.CutOverMigrationWave(ctx, operator, initech, strings.Repeat("d", 64)); err != nil {
		t.Fatal(err)
	}
	if _, err = service.DB.RollBackMigrationWave(ctx, operator, initech, 1, strings.Repeat("e", 64)); err != nil {
		t.Fatal(err)
	}
	newestFirst = append([]string{"/migrated/initech", "/migrated/globex"}, newestFirst...)
	// A freeze window in force; the manager signs in separately to declare
	// another and cancel this one.
	frozenFrom := time.Now().UTC().Truncate(time.Second).Add(-time.Minute)
	frozen, err := service.DB.DeclareMigrationFreeze(ctx, scope, "walk-freeze-close", frozenFrom, frozenFrom.Add(2*time.Hour), "month-end close")
	if err != nil {
		t.Fatal(err)
	}
	paused, err := service.DB.PausePartnerAutomation(ctx, scope, "walk-pause", "acme cut-over")
	if err != nil {
		t.Fatal(err)
	}
	manager := filepath.Join(private, "manager.credential")
	if err = os.WriteFile(manager, managerCredential.Bytes, 0o600); err != nil {
		t.Fatal(err)
	}
	upcoming := time.Now().UTC().Truncate(time.Hour).Add(48 * time.Hour)
	config, result := filepath.Join(private, "config.json"), filepath.Join(private, "result.json")
	wire, _ := json.Marshal(map[string]any{"origin": server.URL, "certificate_der": base64.StdEncoding.EncodeToString(server.Certificate().Raw),
		"tenant": scope.Tenant, "partner": scope.Partner, "credential": credential, "result": result, "first_page": 25, "newest_first": newestFirst,
		"manager_credential": manager, "frozen_until": frozen.EndsAt.Format("2006-01-02 15:04") + " UTC",
		"freeze_start": upcoming.Format("2006-01-02T15:04"), "freeze_end": upcoming.Add(24 * time.Hour).Format("2006-01-02T15:04"),
		"freeze_words": "Starts " + upcoming.Format("2006-01-02 15:04") + " UTC, ends " + upcoming.Add(24*time.Hour).Format("2006-01-02 15:04") + " UTC",
		"paused_since": paused.PausedAt.Format("2006-01-02 15:04") + " UTC"})
	if err = os.WriteFile(config, wire, 0o600); err != nil {
		t.Fatal(err)
	}
	log, err := os.OpenFile(filepath.Join(private, "browser.log"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	child := exec.CommandContext(ctx, "node", "../../scripts/migration-waves-browser.mjs", config)
	child.Cancel = func() error { return child.Process.Signal(os.Interrupt) }
	child.WaitDelay = 5 * time.Second
	child.Stdout, child.Stderr = log, log
	runErr := child.Run()
	var observed struct {
		Phase    string `json:"phase"`
		Browser  string `json:"browser"`
		Node     string `json:"node"`
		Listed   bool   `json:"listed"`
		Older    bool   `json:"older"`
		Compared bool   `json:"compared"`
		Differ   bool   `json:"differences"`
		Frozen   bool   `json:"frozen"`
		Declared bool   `json:"declared"`
		Pause    bool   `json:"pause_and_drain"`
		Axe      int    `json:"accessibility"`
		External int    `json:"external_requests"`
	}
	raw, _ := os.ReadFile(result)
	if json.Unmarshal(raw, &observed) != nil || runErr != nil || observed.Phase != "complete" || !observed.Listed || !observed.Older || !observed.Compared || !observed.Differ ||
		!observed.Frozen || !observed.Declared || !observed.Pause || observed.Axe != 3 || observed.External != 0 {
		t.Fatalf("native migration wave proof failed at %q (%v), protected log %s", observed.Phase, runErr, filepath.Base(private))
	}
	t.Logf("sandboxed %s, Node %s: the Migration tab listed 25 of 27 waves newest first with where each stands, then the two oldest on request; "+
		"a wave's recorded comparisons newest first, and a check's 101 differences in report order with their meaning and next step, 100 then 1 on request; "+
		"the operator saw the freeze in force without controls, and the manager declared another and cancelled it; "+
		"the operator saw automation paused, and the manager saw it drained, resumed it and paused it again; %d axe checks",
		observed.Browser, observed.Node, observed.Axe)
}

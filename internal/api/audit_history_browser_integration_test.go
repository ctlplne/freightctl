//go:build integration && historybrowser && (linux || darwin)

package api

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
)

func TestNativeAuditHistoryBrowserPagesOnlyAuthorizedMetadata(t *testing.T) {
	service, scope, admin, server := browserAPI(t, 5*time.Minute)
	ctx, cancel := context.WithTimeout(t.Context(), 150*time.Second)
	defer cancel()
	private, err := os.MkdirTemp("../../.private", "freightctl-browser-audit-")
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
	adminFile := filepath.Join(private, "auditor.credential")
	if err = os.WriteFile(adminFile, admin.Bytes, 0600); err != nil {
		t.Fatal(err)
	}
	ordinaryFile := filepath.Join(private, "ordinary.credential")
	if err = secure.WriteToken(ordinaryFile); err != nil {
		t.Fatal(err)
	}
	ordinary, err := secure.ReadSecret(ordinaryFile, 64)
	if err != nil {
		t.Fatal(err)
	}
	ordinaryHash := secure.Digest(ordinary.Bytes)
	ordinary.Close()
	if _, err = service.DB.ChangeAccount(ctx, scope, "audit-browser-ordinary", store.AccountCommand{Operation: "create", ID: secure.NewID(), CredentialHash: ordinaryHash,
		Policy: &store.AccountPolicy{Label: "Ordinary reader", Root: "/", Permissions: []string{"read", "list"}}}); err != nil {
		t.Fatal(err)
	}
	resource := secure.NewID()
	ids := make([]string, 0, 3)
	for i := 0; i < 3; i++ {
		tx, err := service.DB.Begin(ctx, scope)
		if err != nil {
			t.Fatal(err)
		}
		id, err := tx.Append(ctx, "AuditBrowserProof", resource, map[string]string{"private": "SECRET-AUDIT-BROWSER-PAYLOAD"})
		if err != nil {
			tx.Tx.Rollback(ctx)
			t.Fatal(err)
		}
		if err = tx.Tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	config, result := filepath.Join(private, "config.json"), filepath.Join(private, "result.json")
	wire, err := json.Marshal(map[string]any{"origin": server.URL, "certificate_der": base64.StdEncoding.EncodeToString(server.Certificate().Raw),
		"tenant": scope.Tenant, "partner": scope.Partner, "auditor_credential": adminFile, "ordinary_credential": ordinaryFile,
		"resource": resource, "ids": ids, "result": result})
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(config, wire, 0600); err != nil {
		t.Fatal(err)
	}
	log, err := os.OpenFile(filepath.Join(private, "browser.log"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	child := exec.CommandContext(ctx, "node", "../../scripts/audit-history-browser.mjs", config)
	child.Stdout, child.Stderr = log, log
	runErr := child.Run()
	var observed struct {
		Phase    string   `json:"phase"`
		Browser  string   `json:"browser"`
		Pages    int      `json:"pages"`
		IDs      []string `json:"ids"`
		Denied   bool     `json:"ordinary_denied"`
		Private  bool     `json:"private_omitted"`
		External int      `json:"external_requests"`
		Axe      int      `json:"accessibility"`
	}
	raw, _ := os.ReadFile(result)
	if json.Unmarshal(raw, &observed) != nil || runErr != nil || observed.Phase != "complete" || observed.Browser == "" || observed.Pages != 3 || !observed.Denied || !observed.Private || observed.External != 0 || observed.Axe != 2 || len(observed.IDs) != 3 {
		t.Fatalf("native audit browser proof failed at %q (%v), protected log %s", observed.Phase, runErr, filepath.Base(private))
	}
	expected := map[string]bool{}
	for _, id := range ids {
		expected[id] = true
	}
	for _, id := range observed.IDs {
		if !expected[id] {
			t.Fatal("browser displayed an event absent from PostgreSQL")
		}
		delete(expected, id)
	}
	if len(expected) != 0 {
		t.Fatal("browser skipped or repeated a PostgreSQL event")
	}
	if strings.Contains(string(raw), "SECRET-AUDIT-BROWSER-PAYLOAD") {
		t.Fatal("browser summary exposed private event payload")
	}
	t.Logf("sandboxed %s: three exact PostgreSQL events paged in the served HTTPS browser; ordinary reader denied; %d accessibility checks", observed.Browser, observed.Axe)
}

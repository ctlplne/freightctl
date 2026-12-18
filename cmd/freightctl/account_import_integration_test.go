//go:build integration

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
)

// TestAccountImportCLIMakesEachPersonOnceWithTheirOwnCredential runs
// account-import against PostgreSQL: a list with problems creates nothing,
// a reader and a stale revision are refused, three people become accounts
// with their own private credential files and home folders, the same list
// again replays them, a taken folder is refused by row, a lost credential
// file is reported instead of being trusted, and a retired template stops
// the import before anything changes.
func TestAccountImportCLIMakesEachPersonOnceWithTheirOwnCredential(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	adminRef, runtimeRef := os.Getenv("FREIGHTCTL_TEST_ADMIN_FILE"), os.Getenv("FREIGHTCTL_TEST_RUNTIME_FILE")
	if adminRef == "" || runtimeRef == "" {
		t.Fatal("real PostgreSQL references required")
	}
	dir := t.TempDir()
	scope := store.Scope{Tenant: secure.NewID(), Partner: secure.NewID()}
	adminToken, readerToken := filepath.Join(dir, "admin"), filepath.Join(dir, "reader")
	for _, p := range []string{adminToken, readerToken} {
		if err := secure.WriteToken(p); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.Provision(ctx, adminRef, scope.Tenant, scope.Partner, adminToken); err != nil {
		t.Fatal(err)
	}
	digest := func(p string) string {
		s, err := secure.ReadSecret(p, 64)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		return secure.Digest(s.Bytes)
	}
	scope.TokenHash = digest(adminToken)
	db, err := store.Open(ctx, runtimeRef)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Pool.Close)
	if _, err = db.ChangeAccount(ctx, scope, "cli-import-reader", store.AccountCommand{Operation: "create", ID: secure.NewID(), CredentialHash: digest(readerToken),
		Policy: &store.AccountPolicy{Label: "reader", Root: "/", Permissions: []string{"read", "list"}}}); err != nil {
		t.Fatal(err)
	}
	mkdir := func(key, path string) {
		t.Helper()
		tx, err := db.Begin(ctx, scope)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Tx.Rollback(ctx)
		if _, err = tx.ApplyPathCommand(ctx, key, store.PathCommand{Operation: "mkdir", Path: path}, 1000); err != nil {
			t.Fatal(err)
		}
		if err = tx.Tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}
	mkdir("cli-import-mkdir", "/partners")
	days := 30
	templateID := secure.NewID()
	if _, err = db.ChangeAccountTemplate(ctx, scope, store.AccountTemplateCommand{Operation: "create", ID: templateID, Template: &store.AccountTemplateInput{
		Label: "Supplier", Root: "/partners", HomeFolders: true, Permissions: []string{"list", "read", "write"}, LifetimeDays: &days}}); err != nil {
		t.Fatal(err)
	}
	write := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	tokens := filepath.Join(dir, "imported")
	reports := 0
	run := func(token, list string, revision string) (map[string]any, *importReport, error) {
		t.Helper()
		reports++
		out := filepath.Join(dir, "report-"+string(rune('a'+reports))+".json")
		var stdout bytes.Buffer
		err := runAccountImport([]string{"-tenant", scope.Tenant, "-partner", scope.Partner, "-dsn-file", runtimeRef, "-token-file", token, "-template", templateID,
			"-template-revision", revision, "-source-file", list, "-token-dir", tokens, "-out", out}, &stdout, &bytes.Buffer{})
		var summary map[string]any
		json.Unmarshal(stdout.Bytes(), &summary)
		var report *importReport
		if raw, rerr := os.ReadFile(out); rerr == nil {
			report = &importReport{}
			if json.Unmarshal(raw, report) != nil {
				t.Fatal("report is not JSON")
			}
			if info, _ := os.Stat(out); info.Mode().Perm() != 0o600 {
				t.Fatal("report mode", info.Mode())
			}
		}
		return summary, report, err
	}

	problems := write("problems.csv", "Dana\nDANA\n")
	if summary, _, err := run(adminToken, problems, "1"); !errors.Is(err, errImportList) || !strings.Contains(strings.Join(toStringList(summary["problems"]), "|"), `Row 2: "DANA" would get the same folder /partners/dana as row 1.`) {
		t.Fatal("a list with problems", err, summary)
	}
	if _, err = os.Stat(tokens); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("a refused list made the credential folder", err)
	}
	people := write("people.csv", "email,label\r\nd@example.test,\"Dana, EU\"\r\na@example.test,Acme Logistics\r\nn@example.test,Nora New\r\n")
	if _, _, err = run(readerToken, people, "1"); !errors.Is(err, store.ErrForbidden) {
		t.Fatal("a reader imported", err)
	}
	if _, _, err = run(adminToken, people, "2"); !errors.Is(err, store.ErrRevision) {
		t.Fatal("a stale revision imported", err)
	}
	summary, report, err := run(adminToken, people, "1")
	if err != nil || report == nil || len(report.Accounts) != 3 || summary["outcomes"].(map[string]any)["created"] != float64(3) {
		t.Fatal("import", err, summary)
	}
	if info, err := os.Lstat(tokens); err != nil || info.Mode().Perm() != 0o700 || !info.IsDir() {
		t.Fatal("credential folder", err)
	}
	want := map[string]string{"Dana, EU": "/partners/dana-eu", "Acme Logistics": "/partners/acme-logistics", "Nora New": "/partners/nora-new"}
	for _, a := range report.Accounts {
		info, err := os.Lstat(a.TokenFile)
		if err != nil || info.Mode().Perm() != 0o600 || a.Outcome != "created" || !a.TokenSignIn || a.Folder != want[a.Label] ||
			a.AccountID != store.ImportAccountID(scope.Tenant, scope.Partner, templateID, a.Label) {
			t.Fatalf("account %+v %v", a, err)
		}
		tx, err := db.Begin(ctx, store.Scope{Tenant: scope.Tenant, Partner: scope.Partner, TokenHash: digest(a.TokenFile)})
		if err != nil || tx.Actor != a.AccountID || tx.Root != want[a.Label] || !tx.Has("write") || tx.Has("admin") {
			t.Fatal("the credential file does not sign in as its account", a.Label, err)
		}
		tx.Tx.Rollback(ctx)
	}
	if summary, report, err = run(adminToken, people, "1"); err != nil || summary["outcomes"].(map[string]any)["replayed"] != float64(3) || !report.Accounts[0].TokenSignIn {
		t.Fatal("the same list again", err, summary)
	}
	mkdir("cli-import-taken", "/partners/zed-ltd")
	if summary, report, err = run(adminToken, write("zed.csv", "Zed Ltd\n"), "1"); err != nil || report.Accounts[0].Outcome != "refused_exists" || report.Accounts[0].TokenFile != "" {
		t.Fatal("a taken folder", err, summary)
	}
	if _, err = os.Lstat(filepath.Join(tokens, "freightctl-"+report.Accounts[0].AccountID+".token")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("a refused row left a credential file", err)
	}
	acme := filepath.Join(tokens, "freightctl-"+store.ImportAccountID(scope.Tenant, scope.Partner, templateID, "Acme Logistics")+".token")
	if err = os.Remove(acme); err != nil {
		t.Fatal(err)
	}
	if summary, report, err = run(adminToken, people, "1"); err != nil || report.Accounts[1].Outcome != "replayed_other_credential" || report.Accounts[1].TokenSignIn {
		t.Fatal("a lost credential file", err, summary)
	}
	if _, err = os.Lstat(acme); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("a credential file that opens nothing was kept", err)
	}
	if _, err = db.ChangeAccountTemplate(ctx, scope, store.AccountTemplateCommand{Operation: "retire", ID: templateID, ExpectedRevision: 1}); err != nil {
		t.Fatal(err)
	}
	if _, _, err = run(adminToken, write("late.csv", "Late Person\n"), "1"); !errors.Is(err, store.ErrTemplateRetired) {
		t.Fatal("a retired template imported", err)
	}
}

func toStringList(v any) []string {
	list, _ := v.([]any)
	out := []string{}
	for _, item := range list {
		if s, ok := item.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

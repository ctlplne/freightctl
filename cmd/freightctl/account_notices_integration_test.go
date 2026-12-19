//go:build integration

package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
)

// TestAccountGroupCLISavesAndListsGroups runs account-group-save,
// account-group-list, sftp-alias-set and sftp-alias-list through the real
// command entry point on PostgreSQL: a reader is refused, a manager creates
// and lists a group and a login name, a second login name is refused, and
// an unknown member is refused by name.
// TestAccountNoticeCLISetsAndReads drives account-notice-set and
// account-notice-status on real PostgreSQL: a manager sets an account's
// stop notice address, a repeat answers the same change, the account reads
// its own and clears it, and another account is refused.
func TestAccountNoticeCLISetsAndReads(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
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
	readerID := secure.NewID()
	if _, err = db.ChangeAccount(ctx, scope, "cli-notice-reader", store.AccountCommand{Operation: "create", ID: readerID, CredentialHash: digest(readerToken),
		Policy: &store.AccountPolicy{Label: "reader", Root: "/", Permissions: []string{"read", "list"}}}); err != nil {
		t.Fatal(err)
	}
	run := func(token, name string, extra ...string) (string, error) {
		t.Helper()
		var out bytes.Buffer
		previous := os.Stdout
		r, w, _ := os.Pipe()
		os.Stdout = w
		done := make(chan struct{})
		go func() { out.ReadFrom(r); close(done) }()
		err := run(append([]string{name, "-dsn-file", runtimeRef, "-token-file", token, "-tenant", scope.Tenant, "-partner", scope.Partner}, extra...))
		w.Close()
		os.Stdout = previous
		<-done
		return out.String(), err
	}
	if _, err = run(readerToken, "account-notice-set", "-account-id", readerID, "-notice-address", "reader@partner.example", "-expected-revision", "1"); !errors.Is(err, store.ErrRevision) {
		t.Fatal("a stale revision was accepted", err)
	}
	if out, err := run(adminToken, "account-notice-set", "-account-id", readerID, "-notice-address", "reader@partner.example"); err != nil || !strings.Contains(out, `"revision":1`) || strings.Contains(out, `"replayed":true`) {
		t.Fatal("manager set", err, out)
	}
	if out, err := run(adminToken, "account-notice-set", "-account-id", readerID, "-notice-address", "reader@partner.example"); err != nil || !strings.Contains(out, `"replayed":true`) {
		t.Fatal("repeat", err, out)
	}
	if out, err := run(readerToken, "account-notice-status", "-account-id", readerID); err != nil || !strings.Contains(out, "reader@partner.example") {
		t.Fatal("own status", err, out)
	}
	if out, err := run(readerToken, "account-notice-set", "-account-id", readerID, "-notice-address", "", "-expected-revision", "1"); err != nil || !strings.Contains(out, `"revision":2`) || strings.Contains(out, "partner.example") {
		t.Fatal("own clear", err, out)
	}
	adminIdentity, err := db.Identity(ctx, scope)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = run(readerToken, "account-notice-status", "-account-id", adminIdentity.Actor); !errors.Is(err, store.ErrForbidden) {
		t.Fatal("an account read another's notice address", err)
	}

	// Turning notices on and running the worker once: only an account
	// manager may, and with no account inside the window nothing is queued.
	settings := filepath.Join(dir, "notice-settings.json")
	if err = os.WriteFile(settings, []byte(`{"lead_days":7,"expected_revision":0,"mail":{"address":"127.0.0.1:2525","server_name":"relay.corp.example",
		"ca_reference":"/etc/freightctl/relay-ca.pem","ca_sha256":"`+strings.Repeat("c", 64)+`","starttls":false,"user":"","password_reference":"","password_sha256":"",
		"from":"freightctl@corp.example","to":""}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err = run(readerToken, "account-notice-settings-set", "-request-file", settings); !errors.Is(err, store.ErrForbidden) {
		t.Fatal("a reader turned notices on", err)
	}
	if out, err := run(adminToken, "account-notice-settings-set", "-request-file", settings); err != nil || !strings.Contains(out, `"lead_days": 7`) || !strings.Contains(out, `"revision": 1`) {
		t.Fatal("settings set", err, out)
	}
	if out, err := run(adminToken, "account-notice-settings-status"); err != nil || !strings.Contains(out, `"lead_days": 7`) || !strings.Contains(out, "relay.corp.example") {
		t.Fatal("settings status", err, out)
	}
	if out, err := run(adminToken, "account-notice-worker", "-once"); err != nil || !strings.Contains(out, `"Queued":0`) || !strings.Contains(out, `"Sent":0`) {
		t.Fatal("worker once", err, out)
	}
	if _, err = run(readerToken, "account-notice-worker", "-once"); !errors.Is(err, store.ErrForbidden) {
		t.Fatal("a reader ran the notice worker", err)
	}
	if out, err := run(adminToken, "account-stop-notices", "-limit", "10"); err != nil || strings.TrimSpace(out) != "{\n  \"notices\": []\n}" {
		t.Fatal("no notices yet", err, out)
	}
	if _, err = run(adminToken, "account-stop-notices", "-limit", "0"); !errors.Is(err, store.ErrNoticeInput) {
		t.Fatal("a zero-length page", err)
	}
	if _, err = run(readerToken, "account-stop-notices"); !errors.Is(err, store.ErrForbidden) {
		t.Fatal("a reader read the notices", err)
	}
}

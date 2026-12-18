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

// TestAttentionDigestCLICreatesListsWorksAndRevokes runs the four
// attention-digest commands through the real entry point on PostgreSQL: a
// reader may not configure a relay, a manager creates a digest from a
// request file, the worker queues its first window and, with nothing on
// the list, mails nothing, the list shows that run, and revocation stops
// the digest.
func TestAttentionDigestCLICreatesListsWorksAndRevokes(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	adminRef, runtimeRef := os.Getenv("FREIGHTCTL_TEST_ADMIN_FILE"), os.Getenv("FREIGHTCTL_TEST_RUNTIME_FILE")
	if adminRef == "" || runtimeRef == "" {
		t.Fatal("real PostgreSQL references required")
	}
	dir := t.TempDir()
	scope := store.Scope{Tenant: secure.NewID(), Partner: secure.NewID()}
	tokens := map[string]string{"admin": filepath.Join(dir, "admin"), "reader": filepath.Join(dir, "reader")}
	for _, p := range tokens {
		if err := secure.WriteToken(p); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.Provision(ctx, adminRef, scope.Tenant, scope.Partner, tokens["admin"]); err != nil {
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
	scope.TokenHash = digest(tokens["admin"])
	db, err := store.Open(ctx, runtimeRef)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Pool.Close)
	if _, err = db.ChangeAccount(ctx, scope, "cli-digest-reader", store.AccountCommand{Operation: "create", ID: secure.NewID(), CredentialHash: digest(tokens["reader"]),
		Policy: &store.AccountPolicy{Label: "reader", Root: "/", Permissions: []string{"read", "list"}}}); err != nil {
		t.Fatal(err)
	}
	run := func(token, name string, extra ...string) (string, error) {
		t.Helper()
		var out bytes.Buffer
		err := runAttentionDigests(name, append([]string{"-dsn-file", runtimeRef, "-token-file", token, "-tenant", scope.Tenant, "-partner", scope.Partner}, extra...), &out, &bytes.Buffer{})
		return out.String(), err
	}
	id := secure.NewID()
	request := filepath.Join(dir, "digest.json")
	body := `{"digest_id":"` + id + `","horizon_seconds":86400,"every_seconds":86400,"mail":{"address":"127.0.0.1:2525","server_name":"relay.freightctl.test","ca_reference":"/etc/freightctl/relay-ca.pem","ca_sha256":"` +
		strings.Repeat("b", 64) + `","starttls":false,"user":"","password_reference":"","password_sha256":"","from":"freightctl@corp.example","to":"ops@partner.example"}}`
	if err = os.WriteFile(request, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err = run(tokens["reader"], "attention-digest-create", "-request-file", request); !errors.Is(err, store.ErrForbidden) {
		t.Fatal("a reader configured a relay", err)
	}
	if out, err := run(tokens["admin"], "attention-digest-create", "-request-file", request); err != nil || !strings.Contains(out, id) || !strings.Contains(out, `"state": "active"`) {
		t.Fatal("create", err, out)
	}
	// The list is empty, so the first window is recorded with nothing to
	// report and no relay is contacted.
	if out, err := run(tokens["admin"], "attention-digest-worker", "-once"); err != nil || !strings.Contains(out, `"Queued":1`) || !strings.Contains(out, `"Empty":1`) || !strings.Contains(out, `"Sent":0`) {
		t.Fatal("worker", err, out)
	}
	if out, err := run(tokens["admin"], "attention-digest-list"); err != nil || !strings.Contains(out, `"state": "nothing_to_report"`) || !strings.Contains(out, "ops@partner.example") {
		t.Fatal("list", err, out)
	}
	if out, err := run(tokens["admin"], "attention-digest-revoke", "-digest-id", id); err != nil || !strings.Contains(out, `"state": "revoked"`) {
		t.Fatal("revoke", err, out)
	}
	if out, err := run(tokens["admin"], "attention-digest-list"); err != nil || !strings.Contains(out, `"state": "revoked"`) {
		t.Fatal("list after revoke", err, out)
	}
}

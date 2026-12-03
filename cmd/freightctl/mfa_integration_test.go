//go:build integration

package main

import (
	"context"
	"encoding/base32"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
)

// TestMFACLIEnrollConfirmResetKeepsSecretsOffStdout runs the real command
// entry point against PostgreSQL: the enrollment secret and recovery codes go
// only to a new protected file, codes are read from a protected file, and an
// administrator reset is refused to an ordinary account.
func TestMFACLIEnrollConfirmResetKeepsSecretsOffStdout(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	adminRef, runtimeRef := os.Getenv("FREIGHTCTL_TEST_ADMIN_FILE"), os.Getenv("FREIGHTCTL_TEST_RUNTIME_FILE")
	if adminRef == "" || runtimeRef == "" {
		t.Fatal("real PostgreSQL references required")
	}
	dir := t.TempDir()
	scope := store.Scope{Tenant: secure.NewID(), Partner: secure.NewID()}
	adminToken, personToken, mfaKey := filepath.Join(dir, "admin"), filepath.Join(dir, "person"), filepath.Join(dir, "mfa-key")
	for _, p := range []string{adminToken, personToken, mfaKey} {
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
	personID := secure.NewID()
	if _, err = db.ChangeAccount(ctx, scope, "cli-person", store.AccountCommand{Operation: "create", ID: personID, CredentialHash: digest(personToken),
		Policy: &store.AccountPolicy{Label: "cli person", Root: "/", Permissions: []string{"read"}}}); err != nil {
		t.Fatal(err)
	}
	command := func(token, name string, extra ...string) ([]byte, error) {
		t.Helper()
		output, err := os.CreateTemp(dir, "command-output-*")
		if err != nil {
			t.Fatal(err)
		}
		previous := os.Stdout
		os.Stdout = output
		defer func() { os.Stdout = previous; output.Close() }()
		err = run(append([]string{name, "-dsn-file", runtimeRef, "-token-file", token, "-tenant", scope.Tenant, "-partner", scope.Partner}, extra...))
		if _, e := output.Seek(0, 0); e != nil {
			t.Fatal(e)
		}
		body, e := io.ReadAll(io.LimitReader(output, 32<<10))
		if e != nil {
			t.Fatal(e)
		}
		return body, err
	}
	var status store.MFAStatus
	if out, err := command(personToken, "mfa-status"); err != nil || json.Unmarshal(out, &status) != nil || status.State != "none" || status.AccountID != personID {
		t.Fatalf("status: %v %s", err, out)
	}
	enrollFile := filepath.Join(dir, "enrollment.json")
	out, err := command(personToken, "mfa-enroll", "-mfa-key-file", mfaKey, "-idempotency-key", "cli-enroll", "-output", enrollFile)
	if err != nil {
		t.Fatalf("enroll: %v %s", err, out)
	}
	info, err := os.Lstat(enrollFile)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
		t.Fatal("enrollment file must be a private regular file", err)
	}
	raw, err := os.ReadFile(enrollFile)
	if err != nil {
		t.Fatal(err)
	}
	var enrollment store.MFAEnrollment
	if json.Unmarshal(raw, &enrollment) != nil || len(enrollment.RecoveryCodes) != 10 || enrollment.Status.State != "pending" {
		t.Fatal("enrollment file contents")
	}
	if strings.Contains(string(out), enrollment.Secret) || strings.Contains(string(out), enrollment.RecoveryCodes[0]) || !strings.Contains(string(out), `"output"`) {
		t.Fatalf("secrets reached stdout: %s", out)
	}
	if _, err = command(personToken, "mfa-enroll", "-mfa-key-file", mfaKey, "-idempotency-key", "cli-enroll", "-output", enrollFile); err == nil {
		t.Fatal("enrollment overwrote an existing file")
	}
	seed, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(enrollment.Secret)
	if err != nil {
		t.Fatal(err)
	}
	codeFile := func(code string) string {
		p := filepath.Join(t.TempDir(), "code")
		if err := os.WriteFile(p, []byte(code+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	if _, err = command(personToken, "mfa-confirm", "-mfa-key-file", mfaKey, "-idempotency-key", "cli-confirm-bad", "-mfa-code-file", codeFile("000000x")); !errors.Is(err, store.ErrMFAInvalid) && !errors.Is(err, store.ErrMFAInput) {
		t.Fatal("malformed code accepted", err)
	}
	var result store.MFAResult
	out, err = command(personToken, "mfa-confirm", "-mfa-key-file", mfaKey, "-idempotency-key", "cli-confirm", "-mfa-code-file", codeFile(secure.TOTPCodeForTest(seed, secure.TOTPStep(time.Now()))))
	if err != nil || json.Unmarshal(out, &result) != nil || result.Status.State != "active" {
		t.Fatalf("confirm: %v %s", err, out)
	}
	if _, err = command(personToken, "mfa-reset", "-account-id", personID, "-idempotency-key", "cli-self-reset"); !errors.Is(err, store.ErrForbidden) {
		t.Fatal("an ordinary account reset MFA", err)
	}
	out, err = command(adminToken, "mfa-reset", "-account-id", personID, "-idempotency-key", "cli-reset")
	if err != nil || json.Unmarshal(out, &result) != nil || result.Status.State != "disabled" || result.Status.LastOperation != "reset" {
		t.Fatalf("reset: %v %s", err, out)
	}
	if out, err = command(adminToken, "mfa-status", "-account-id", personID); err != nil || json.Unmarshal(out, &status) != nil || status.State != "disabled" || status.ChangedBy == personID {
		t.Fatalf("administrator status: %v %s", err, out)
	}
	if _, err = command(personToken, "mfa-enroll", "-idempotency-key", "cli-enroll-nokey", "-output", filepath.Join(dir, "other.json")); err == nil {
		t.Fatal("enrollment without a key reference succeeded")
	}
}

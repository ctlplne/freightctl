//go:build integration

package main

import (
	"context"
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

// TestGuestRegistrationCLIPublishesApprovesDeclinesAndKeepsSecretsOffStdout
// runs the real command entry point against PostgreSQL: an inviter publishes
// a sign-up form (its link secret only in a new protected file), two people
// ask through the form's link, the inviter approves one (the passcode only
// in a new protected file) and an account manager declines the other, and
// the form closes. The approved person's claim and passcode redeem a
// credential.
func TestGuestRegistrationCLIPublishesApprovesDeclinesAndKeepsSecretsOffStdout(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	adminRef, runtimeRef := os.Getenv("FREIGHTCTL_TEST_ADMIN_FILE"), os.Getenv("FREIGHTCTL_TEST_RUNTIME_FILE")
	if adminRef == "" || runtimeRef == "" {
		t.Fatal("real PostgreSQL references required")
	}
	dir := t.TempDir()
	scope := store.Scope{Tenant: secure.NewID(), Partner: secure.NewID()}
	adminToken, inviterToken := filepath.Join(dir, "admin"), filepath.Join(dir, "inviter")
	for _, p := range []string{adminToken, inviterToken} {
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
	inviterID := secure.NewID()
	if _, err = db.ChangeAccount(ctx, scope, "cli-signup-inviter", store.AccountCommand{Operation: "create", ID: inviterID, CredentialHash: digest(inviterToken),
		Policy: &store.AccountPolicy{Label: "cli sign-up inviter", Root: "/", Permissions: []string{"read", "write", "list"}}}); err != nil {
		t.Fatal(err)
	}
	tx, err := db.Begin(ctx, scope)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"/partners", "/partners/new"} {
		if _, err = tx.ApplyPathCommand(ctx, "cli-signup-mkdir"+strings.ReplaceAll(p, "/", "-"), store.PathCommand{Operation: "mkdir", Path: p}, 1000); err != nil {
			t.Fatal(err)
		}
	}
	if err = tx.Tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err = db.SetGuestDelegation(ctx, scope, "cli-signup-delegate", store.GuestDelegationInput{InviterID: inviterID, Folders: []string{"/partners/new"},
		Permissions: []string{"list", "read"}, MaxDays: 3, MaxGuests: 2}); err != nil {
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
		body, e := io.ReadAll(io.LimitReader(output, 64<<10))
		if e != nil {
			t.Fatal(e)
		}
		return body, err
	}
	write := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	form := write("form.json", `{"label":"New partner sign-up","namespace_root":"/partners/new","permissions":["list","read"],"guest_expires_in_seconds":86400,"expires_in_seconds":86400,"max_requests":5}`)
	if _, err = command(inviterToken, "guest-registration-publish", "-request-file", write("bad.json", `{"label":"x","namespace_root":"/partners/new","permissions":["list"],"guest_expires_in_seconds":86400,"expires_in_seconds":86400,"max_requests":5,"extra":1}`),
		"-idempotency-key", "cli-publish-bad", "-output", filepath.Join(dir, "bad-link.json")); !errors.Is(err, store.ErrRegistrationInput) {
		t.Fatal("an unknown field was accepted", err)
	}
	linkFile := filepath.Join(dir, "link.json")
	out, err := command(inviterToken, "guest-registration-publish", "-request-file", form, "-idempotency-key", "cli-publish", "-output", linkFile)
	if err != nil {
		t.Fatal(err, string(out))
	}
	saved, err := os.ReadFile(linkFile)
	if err != nil {
		t.Fatal(err)
	}
	var link registrationLink
	if json.Unmarshal(saved, &link) != nil || len(link.Secret) != 64 || link.Fragment != "#register="+scope.Tenant+"/"+scope.Partner+"/"+link.Form.ID+"/"+link.Secret {
		t.Fatalf("link file: %s", saved)
	}
	if info, err := os.Stat(linkFile); err != nil || info.Mode().Perm()&0o077 != 0 {
		t.Fatal("the link file is readable by others")
	}
	if strings.Contains(string(out), link.Secret) || !strings.Contains(string(out), link.Form.ID) {
		t.Fatalf("stdout: %s", out)
	}
	if out, err = command(inviterToken, "guest-registration-publish", "-request-file", form, "-idempotency-key", "cli-publish", "-output", filepath.Join(dir, "again.json")); err != nil || !strings.Contains(string(out), `"replayed":true`) {
		t.Fatal("replay", err, string(out))
	}
	if _, err = os.Stat(filepath.Join(dir, "again.json")); !os.IsNotExist(err) {
		t.Fatal("a replay wrote a link file")
	}

	// People ask over HTTPS in production; the same store calls here.
	ask := func(key, name, email string) (*store.GuestRegistrationReceipt, string) {
		t.Helper()
		d, _ := secure.ShareSecretDigest(link.Secret)
		s, err := db.GuestRegistrationScope(ctx, scope.Tenant, scope.Partner, link.Form.ID, d)
		if err != nil {
			t.Fatal(err)
		}
		tx, err := db.Begin(ctx, s)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Tx.Rollback(ctx)
		receipt, claim, err := tx.SubmitGuestRegistration(ctx, link.Form.ID, key, store.GuestRegistrationInput{Name: name, Email: email}, store.MaxSignupProofBits)
		if err != nil {
			t.Fatal(err)
		}
		defer claim.Close()
		if err = tx.Tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		return receipt, string(claim.Bytes)
	}
	nora, noraClaim := ask("nora", "Nora New", "nora@new.example")
	omar, _ := ask("omar", "Omar Other", "omar@other.example")
	if out, err = command(inviterToken, "guest-registration-list"); err != nil || !strings.Contains(string(out), "nora@new.example") || !strings.Contains(string(out), `"pending_requests":2`) ||
		strings.Contains(string(out), noraClaim) {
		t.Fatal("list", err, string(out))
	}
	approve := write("approve.json", `{"invitation_expires_in_seconds":3600}`)
	passcodeFile := filepath.Join(dir, "passcode.json")
	if _, err = command(adminToken, "guest-registration-approve", "-registration-id", nora.RequestID, "-request-file", approve, "-idempotency-key", "cli-approve-admin", "-output", filepath.Join(dir, "admin-passcode.json")); !errors.Is(err, store.ErrRegistrationNotInviter) {
		t.Fatal("an account manager approved", err)
	}
	if out, err = command(inviterToken, "guest-registration-approve", "-registration-id", nora.RequestID, "-request-file", approve, "-idempotency-key", "cli-approve", "-output", passcodeFile); err != nil ||
		!strings.Contains(string(out), `"status":"approved"`) {
		t.Fatal("approve", err, string(out))
	}
	var approval store.GuestRegistrationApproval
	if saved, err = os.ReadFile(passcodeFile); err != nil || json.Unmarshal(saved, &approval) != nil || len(approval.Passcode) != 11 || strings.Contains(string(out), approval.Passcode) {
		t.Fatal("the passcode belongs only in the new file", err)
	}
	if info, err := os.Stat(passcodeFile); err != nil || info.Mode().Perm()&0o077 != 0 {
		t.Fatal("the passcode file is readable by others")
	}
	d, _ := secure.ShareSecretDigest(noraClaim)
	if _, credential, err := db.RedeemGuestInvitation(ctx, scope.Tenant, scope.Partner, approval.Invitation.ID, d, approval.Passcode); err != nil {
		t.Fatal(err)
	} else {
		credential.Close()
	}
	if out, err = command(adminToken, "guest-registration-decline", "-registration-id", omar.RequestID, "-idempotency-key", "cli-decline"); err != nil || !strings.Contains(string(out), `"status":"declined"`) {
		t.Fatal("decline", err, string(out))
	}
	if out, err = command(inviterToken, "guest-registration-close", "-registration-id", link.Form.ID, "-idempotency-key", "cli-close"); err != nil || !strings.Contains(string(out), `"status":"closed"`) {
		t.Fatal("close", err, string(out))
	}
	if out, err = command(adminToken, "guest-registration-list"); err != nil || !strings.Contains(string(out), `"account_manager":true`) || !strings.Contains(string(out), `"status":"closed"`) ||
		strings.Contains(string(out), approval.Passcode) {
		t.Fatal("manager list", err, string(out))
	}
}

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

// TestGuestCLIDelegatesInvitesRecoversRevokesAndKeepsSecretsOffStdout runs
// the real command entry point against PostgreSQL as an account manager and
// a regular inviter: the manager delegates a folder, the inviter invites and
// recovers a guest (secrets only to new protected files), then revokes it,
// and the manager withdraws the delegation.
func TestGuestCLIDelegatesInvitesRecoversRevokesAndKeepsSecretsOffStdout(t *testing.T) {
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
	inviterID := secure.NewID()
	if _, err = db.ChangeAccount(ctx, scope, "cli-inviter", store.AccountCommand{Operation: "create", ID: inviterID, CredentialHash: digest(readerToken),
		Policy: &store.AccountPolicy{Label: "cli inviter", Root: "/", Permissions: []string{"read", "write", "list", "deliver"}}}); err != nil {
		t.Fatal(err)
	}
	tx, err := db.Begin(ctx, scope)
	if err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{"/clients", "/clients/acme"} {
		if _, err = tx.ApplyPathCommand(ctx, "cli-guest-mkdir"+strings.ReplaceAll(dir, "/", "-"), store.PathCommand{Operation: "mkdir", Path: dir}, 1000); err != nil {
			t.Fatal(err)
		}
	}
	if err = tx.Tx.Commit(ctx); err != nil {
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
	write := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	delegation := write("delegation.json", `{"inviter_id":"`+inviterID+`","folders":["/clients/acme"],"permissions":["list","read"],"max_days":3,"max_guests":2}`)
	if _, err = command(readerToken, "guest-delegate", "-request-file", delegation, "-idempotency-key", "self-delegate"); !errors.Is(err, store.ErrForbidden) {
		t.Fatal("a regular account delegated", err)
	}
	if out, err := command(adminToken, "guest-delegate", "-request-file", delegation, "-idempotency-key", "cli-delegate"); err != nil || !strings.Contains(string(out), `"state":"active"`) {
		t.Fatal("delegate", err, string(out))
	}
	invite := write("invite.json", `{"label":"Acme auditor","namespace_root":"/clients/acme","permissions":["read","list"],"expires_in_seconds":86400,"invitation_expires_in_seconds":3600}`)
	secrets := filepath.Join(dir, "invitation.json")
	out, err := command(readerToken, "guest-invite", "-request-file", invite, "-idempotency-key", "cli-invite", "-output", secrets)
	if err != nil {
		t.Fatal(err, string(out))
	}
	saved, err := os.ReadFile(secrets)
	if err != nil {
		t.Fatal(err)
	}
	var issue store.GuestIssue
	if json.Unmarshal(saved, &issue) != nil || len(issue.Secret) != 64 || len(issue.Passcode) != 11 || issue.Guest.Status != "invited" {
		t.Fatalf("secrets file: %s", saved)
	}
	if info, err := os.Stat(secrets); err != nil || info.Mode().Perm()&0o077 != 0 {
		t.Fatal("the invitation file is readable by others")
	}
	if strings.Contains(string(out), issue.Secret) || strings.Contains(string(out), issue.Passcode) || !strings.Contains(string(out), issue.Guest.ID) {
		t.Fatalf("stdout: %s", out)
	}
	if out, err = command(readerToken, "guest-invite", "-request-file", invite, "-idempotency-key", "cli-invite", "-output", filepath.Join(dir, "again.json")); err != nil || !strings.Contains(string(out), `"replayed":true`) {
		t.Fatal("replay", err, string(out))
	}
	if _, err = os.Stat(filepath.Join(dir, "again.json")); !os.IsNotExist(err) {
		t.Fatal("a replay wrote a secrets file")
	}
	if _, err = command(readerToken, "guest-invite", "-request-file", invite, "-idempotency-key", "cli-invite-2", "-output", secrets); err == nil {
		t.Fatal("overwrote an existing invitation file")
	}
	// A pending guest keeps its account while a new protected invitation
	// replaces the one whose link was lost.
	recoverRequest := write("recover.json", `{"invitation_expires_in_seconds":900}`)
	reinvitedPath := filepath.Join(dir, "reinvited.json")
	if out, err = command(readerToken, "guest-reinvite", "-guest-id", issue.Guest.ID, "-request-file", recoverRequest,
		"-idempotency-key", "cli-reinvite", "-output", reinvitedPath); err != nil || !strings.Contains(string(out), `"purpose":"invite"`) {
		t.Fatal("reinvite", err, string(out))
	}
	reinvitedRaw, err := os.ReadFile(reinvitedPath)
	var reinvited store.GuestIssue
	if err != nil || json.Unmarshal(reinvitedRaw, &reinvited) != nil || reinvited.Guest.ID != issue.Guest.ID || reinvited.Invitation.ID == issue.Invitation.ID ||
		len(reinvited.Secret) != 64 || strings.Contains(string(out), reinvited.Secret) || strings.Contains(string(out), reinvited.Passcode) {
		t.Fatal("reinvite did not protect the new link", err)
	}
	oldDigest, _ := secure.ShareSecretDigest(issue.Secret)
	if _, credential, err := db.RedeemGuestInvitation(ctx, scope.Tenant, scope.Partner, issue.Invitation.ID, oldDigest, issue.Passcode); !errors.Is(err, store.ErrInvitationUsed) {
		if credential != nil {
			credential.Close()
		}
		t.Fatal("old invitation still redeemed", err)
	}
	issue = reinvited
	// The guest redeems over HTTPS in production; the same store call here.
	d, _ := secure.ShareSecretDigest(issue.Secret)
	if _, credential, err := db.RedeemGuestInvitation(ctx, scope.Tenant, scope.Partner, issue.Invitation.ID, d, issue.Passcode); err != nil {
		t.Fatal(err)
	} else {
		credential.Close()
	}
	out, err = command(readerToken, "guest-status", "-guest-id", issue.Guest.ID)
	if err != nil || !strings.Contains(string(out), `"status":"active"`) {
		t.Fatal("status", err, string(out))
	}
	recovery := filepath.Join(dir, "recovery.json")
	if out, err = command(readerToken, "guest-recover", "-guest-id", issue.Guest.ID, "-request-file", recoverRequest, "-idempotency-key", "cli-recover", "-output", recovery); err != nil || !strings.Contains(string(out), `"purpose":"recover"`) {
		t.Fatal("recover", err, string(out))
	}
	var recovered store.GuestIssue
	if saved, err = os.ReadFile(recovery); err != nil || json.Unmarshal(saved, &recovered) != nil || len(recovered.Secret) != 64 ||
		strings.Contains(string(out), recovered.Secret) || strings.Contains(string(out), recovered.Passcode) {
		t.Fatal("recovery secrets belong only in the new file", err)
	}
	if out, err = command(adminToken, "guest-list"); err != nil || !strings.Contains(string(out), issue.Guest.ID) || !strings.Contains(string(out), `"account_manager":true`) {
		t.Fatal("manager list", err, string(out))
	}
	if out, err = command(readerToken, "guest-revoke", "-guest-id", issue.Guest.ID, "-idempotency-key", "cli-revoke"); err != nil || !strings.Contains(string(out), `"status":"revoked"`) {
		t.Fatal("revoke", err, string(out))
	}
	if out, err = command(adminToken, "guest-delegation-list"); err != nil || !strings.Contains(string(out), inviterID) {
		t.Fatal("delegation list", err, string(out))
	}
	if out, err = command(adminToken, "guest-delegation-withdraw", "-guest-id", inviterID, "-idempotency-key", "cli-withdraw"); err != nil || !strings.Contains(string(out), `"state":"withdrawn"`) {
		t.Fatal("withdraw", err, string(out))
	}
	if _, err = command(readerToken, "guest-invite", "-request-file", invite, "-idempotency-key", "cli-invite-late", "-output", filepath.Join(dir, "late.json")); !errors.Is(err, store.ErrGuestDelegation) {
		t.Fatal("invited after withdrawal", err)
	}
}

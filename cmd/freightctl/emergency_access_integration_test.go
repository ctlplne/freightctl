//go:build integration

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/jackc/pgx/v5"
)

// When every manager of a partner is locked out, whoever holds the database
// administrator reference opens emergency access: a new owner-only
// credential for an account that may manage accounts and read the audit
// history and nothing more, labeled with the reason and expiring by
// itself. Account managers see it in Attention, the audit history records
// why, and once expired it is refused like any expired credential. A
// refused request leaves no credential behind and an existing file is
// never overwritten.
func TestEmergencyAccessOpensATimeLimitedAuditedWayBackIn(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	adminRef, runtimeRef := os.Getenv("FREIGHTCTL_TEST_ADMIN_FILE"), os.Getenv("FREIGHTCTL_TEST_RUNTIME_FILE")
	if adminRef == "" || runtimeRef == "" {
		t.Fatal("real PostgreSQL references required")
	}
	dir := privateCLIDirectory(t)
	scope := store.Scope{Tenant: secure.NewID(), Partner: secure.NewID()}
	managerToken := filepath.Join(dir, "manager.token")
	if err := secure.WriteToken(managerToken); err != nil {
		t.Fatal(err)
	}
	if err := store.Provision(ctx, adminRef, scope.Tenant, scope.Partner, managerToken); err != nil {
		t.Fatal(err)
	}
	digest := func(p string) string {
		t.Helper()
		s, err := secure.ReadSecret(p, 64)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		return secure.Digest(s.Bytes)
	}
	scope.TokenHash = digest(managerToken)
	db, err := store.Open(ctx, runtimeRef)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Pool.Close)

	// Refused requests leave no credential behind.
	for name, c := range map[string]struct {
		reason      string
		permissions []string
		lifetime    time.Duration
		partner     string
		want        error
	}{
		"no reason":             {"", nil, time.Hour, scope.Partner, store.ErrEmergencyAccessInput},
		"a line break":          {"INC-1\nand more", nil, time.Hour, scope.Partner, store.ErrEmergencyAccessInput},
		"a reason too long":     {strings.Repeat("x", 111), nil, time.Hour, scope.Partner, store.ErrEmergencyAccessInput},
		"too short a lifetime":  {"INC-1", nil, 30 * time.Second, scope.Partner, store.ErrEmergencyAccessInput},
		"too long a lifetime":   {"INC-1", nil, 25 * time.Hour, scope.Partner, store.ErrEmergencyAccessInput},
		"an unknown permission": {"INC-1", []string{"admin", "superuser"}, time.Hour, scope.Partner, store.ErrEmergencyAccessInput},
		"an unknown partner":    {"INC-1", nil, time.Hour, secure.NewID(), store.ErrNotFound},
	} {
		path := filepath.Join(dir, strings.ReplaceAll(name, " ", "-")+".token")
		if err := runEmergencyAccess(ctx, adminRef, scope.Tenant, c.partner, path, c.reason, c.permissions, c.lifetime, io.Discard, io.Discard); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", name, err, c.want)
		}
		if _, err := os.Lstat(path); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%s left a credential behind: %v", name, err)
		}
	}

	// Opened for an hour, for a stated reason.
	path := filepath.Join(dir, "emergency.token")
	var out, warning bytes.Buffer
	before := time.Now()
	if err = runEmergencyAccess(ctx, adminRef, scope.Tenant, scope.Partner, path, "INC-2041 sole manager lost MFA", nil, time.Hour, &out, &warning); err != nil {
		t.Fatal("emergency access", err)
	}
	var grant store.EmergencyAccessGrant
	if json.Unmarshal(out.Bytes(), &grant) != nil || !store.ValidID(grant.AccountID) || grant.Label != "Emergency access: INC-2041 sole manager lost MFA" ||
		!slices.Equal(grant.Permissions, store.DefaultEmergencyPermissions) || grant.Root != "/" ||
		grant.ExpiresAt.Before(before.Add(59*time.Minute)) || grant.ExpiresAt.After(time.Now().Add(61*time.Minute)) {
		t.Fatalf("the grant: %s", out.Bytes())
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 || info.Size() != 64 {
		t.Fatalf("the emergency credential file: %v %v", info, err)
	}
	if credential, _ := os.ReadFile(path); bytes.Contains(out.Bytes(), credential) || bytes.Contains(warning.Bytes(), credential) {
		t.Fatal("the credential was printed")
	}
	if !strings.Contains(warning.String(), "Revoke it") {
		t.Fatalf("no warning: %q", warning.String())
	}

	// It signs in with exactly those permissions, and can do what it is for:
	// see the partner's accounts.
	emergency := store.Scope{Tenant: scope.Tenant, Partner: scope.Partner, TokenHash: digest(path)}
	identity, err := db.Identity(ctx, emergency)
	if err != nil || identity.Actor != grant.AccountID {
		t.Fatalf("the emergency identity: %+v %v", identity, err)
	}
	got := append([]string{}, identity.Permissions...)
	want := append([]string{}, store.DefaultEmergencyPermissions...)
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatalf("emergency permissions %v, want %v", got, want)
	}
	page, err := db.Accounts(ctx, emergency, "", 100)
	if err != nil || !slices.ContainsFunc(page.Accounts, func(a store.Account) bool {
		return a.ID == grant.AccountID && a.Label == grant.Label && a.Root == "/" && a.ExpiresAt != nil
	}) {
		t.Fatalf("the emergency account cannot see the accounts it repairs: %+v %v", page, err)
	}

	// Every account manager sees it among the credentials that expire soon.
	attention, err := db.Attention(ctx, scope, 2*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	seen := false
	for _, s := range attention.Sections {
		for _, item := range s.Items {
			seen = seen || (s.Kind == "credential_expiry" && item.ResourceID == grant.AccountID && item.Label == grant.Label && strings.HasPrefix(item.Detail, "expires_soon"))
		}
	}
	if !seen {
		t.Fatalf("Attention does not show the emergency account: %+v", attention.Sections)
	}

	// The audit history records why, and how it was opened.
	ref, err := secure.ReadSecret(adminRef, 4096)
	if err != nil {
		t.Fatal(err)
	}
	admin, err := pgx.Connect(ctx, string(ref.Bytes))
	ref.Close()
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close(ctx)
	var reason, through, kind string
	if err = admin.QueryRow(ctx, `SELECT kind,payload->>'reason',payload->>'granted_through' FROM events WHERE tenant_id=$1 AND event_id=$2`, scope.Tenant, grant.EventID).
		Scan(&kind, &reason, &through); err != nil || kind != "EmergencyAccessGranted" || reason != "INC-2041 sole manager lost MFA" || through != "database administrator reference" {
		t.Fatal("the audit event", kind, reason, through, err)
	}

	// An existing file is never overwritten.
	if err = runEmergencyAccess(ctx, adminRef, scope.Tenant, scope.Partner, path, "INC-2042 second try", nil, time.Hour, io.Discard, io.Discard); err == nil {
		t.Fatal("a second grant overwrote the credential file")
	}
	if digest(path) != emergency.TokenHash {
		t.Fatal("the first credential changed")
	}

	// Once its time is up (moved into the past here, as the clock would),
	// the credential is refused like any expired one.
	if _, err = admin.Exec(ctx, `UPDATE credentials SET expires_at=clock_timestamp()-interval '1 second' WHERE tenant_id=$1 AND partner_id=$2 AND actor_id=$3`,
		scope.Tenant, scope.Partner, grant.AccountID); err != nil {
		t.Fatal(err)
	}
	if _, err = db.Identity(ctx, emergency); err == nil {
		t.Fatal("an expired emergency credential still signs in")
	}
}

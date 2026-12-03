//go:build integration

package store

import (
	"errors"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
)

func TestAttentionListsExpiringCredentialsOverdueAndMissedReportsByPermission(t *testing.T) {
	f := newBrowserFixture(t)
	now := time.Now().UTC()
	soon := now.Add(2 * time.Hour).Truncate(time.Microsecond)
	later := now.Add(200 * 24 * time.Hour).Truncate(time.Microsecond)
	reader := AccountCommand{Operation: "create", ID: secure.NewID(), CredentialHash: secure.Digest([]byte("attention-reader")), Policy: &AccountPolicy{Label: "Expiring partner", Root: "/", Permissions: []string{"read", "list"}, ExpiresAt: &soon}}
	for key, command := range map[string]AccountCommand{
		"attention-soon":  reader,
		"attention-later": {Operation: "create", ID: secure.NewID(), CredentialHash: secure.Digest([]byte("attention-later")), Policy: &AccountPolicy{Label: "Later", Root: "/", Permissions: []string{"read"}, ExpiresAt: &later}},
		"attention-never": {Operation: "create", ID: secure.NewID(), CredentialHash: secure.Digest([]byte("attention-never")), Policy: &AccountPolicy{Label: "Never", Root: "/", Permissions: []string{"read"}}},
	} {
		if _, err := f.db.ChangeAccount(f.ctx, f.scope, key, command); err != nil {
			t.Fatal(err)
		}
	}
	revoked := AccountCommand{Operation: "create", ID: secure.NewID(), CredentialHash: secure.Digest([]byte("attention-revoked")), Policy: &AccountPolicy{Label: "Revoked", Root: "/", Permissions: []string{"read"}, ExpiresAt: &soon}}
	if _, err := f.db.ChangeAccount(f.ctx, f.scope, "attention-revoked", revoked); err != nil {
		t.Fatal(err)
	}
	if _, err := f.db.ChangeAccount(f.ctx, f.scope, "attention-revoke", AccountCommand{Operation: "revoke", ID: revoked.ID, ExpectedRevision: 1}); err != nil {
		t.Fatal(err)
	}
	d, err := f.db.CreateActivityReportDefinition(f.ctx, f.scope, ActivityReportDefinitionInput{RequestKey: "attention-definition", Name: "Attention", Kinds: []string{"AttentionFixture"}, WindowSeconds: 60})
	if err != nil {
		t.Fatal(err)
	}
	second := now.Truncate(time.Second)
	overdue, err := f.db.CreateActivityReportSchedule(f.ctx, f.scope, ActivityReportScheduleInput{RequestKey: "attention-overdue", DefinitionID: d.ID, FirstDue: second.Add(-400 * time.Second).Format(time.RFC3339), EverySeconds: 3600, GraceSeconds: 60})
	if err != nil {
		t.Fatal(err)
	}
	missed, err := f.db.CreateActivityReportSchedule(f.ctx, f.scope, ActivityReportScheduleInput{RequestKey: "attention-missed", DefinitionID: d.ID, FirstDue: second.Add(-125 * time.Second).Format(time.RFC3339), EverySeconds: 60, GraceSeconds: 30})
	if err != nil {
		t.Fatal(err)
	}
	if claim, err := f.db.ClaimActivityReportSchedule(f.ctx, f.scope, missed.ID, secure.NewID(), 30*time.Second); err != nil || claim.Missed != 2 {
		t.Fatalf("missed claim: %+v %v", claim, err)
	}
	if _, err = f.db.CreateActivityReportSchedule(f.ctx, f.scope, ActivityReportScheduleInput{RequestKey: "attention-future", DefinitionID: d.ID, FirstDue: second.Add(time.Hour).Format(time.RFC3339), EverySeconds: 3600, GraceSeconds: 60}); err != nil {
		t.Fatal(err)
	}

	a, err := f.db.Attention(f.ctx, f.scope, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	sections := map[string]AttentionSection{}
	for _, s := range a.Sections {
		sections[s.Kind] = s
	}
	if a.Horizon != 86400 || len(a.Sections) != 3 {
		t.Fatalf("attention shape: %+v", a)
	}
	expiry := sections["credential_expiry"]
	if !expiry.Visible || len(expiry.Items) != 1 || expiry.Items[0].ResourceID != reader.ID || expiry.Items[0].Detail != "expires_soon" || !expiry.Items[0].At.Equal(soon) || expiry.Items[0].Label != "Expiring partner" {
		t.Fatalf("expiring credentials: %+v", expiry)
	}
	late := sections["report_schedule_overdue"]
	if !late.Visible || len(late.Items) != 1 || late.Items[0].ResourceID != overdue.ID || late.Items[0].Detail != "no_worker_claimed" {
		t.Fatalf("overdue schedules: %+v", late)
	}
	gone := sections["report_windows_missed"]
	if !gone.Visible || len(gone.Items) != 1 || gone.Items[0].ResourceID != missed.ID || gone.Items[0].Detail != "missed 2 window(s)" {
		t.Fatalf("missed windows: %+v", gone)
	}

	child := Scope{Tenant: f.scope.Tenant, Partner: f.scope.Partner, TokenHash: reader.CredentialHash}
	limited, err := f.db.Attention(f.ctx, child, 24*time.Hour)
	if err != nil || len(limited.Sections) != 3 {
		t.Fatalf("limited attention: %+v %v", limited, err)
	}
	for _, s := range limited.Sections {
		if s.Visible || len(s.Items) != 0 {
			t.Fatalf("unprivileged caller saw %s: %+v", s.Kind, s)
		}
	}
	for _, bad := range []time.Duration{time.Minute, 91 * 24 * time.Hour, time.Hour + time.Millisecond} {
		if _, err = f.db.Attention(f.ctx, f.scope, bad); !errors.Is(err, ErrLimit) {
			t.Fatalf("horizon %s accepted: %v", bad, err)
		}
	}
}

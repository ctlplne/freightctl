//go:build integration

package store

import (
	"errors"
	"path/filepath"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
)

func TestSavedActivityReportDefinitionsAreImmutableScopedAndIdempotent(t *testing.T) {
	f := newBrowserFixture(t)
	ctx := f.ctx
	input := ActivityReportDefinitionInput{RequestKey: "morning", Name: "Morning exchange", Kinds: []string{"FileAccepted", "DeliveryTransitioned"}, WindowSeconds: 86400}
	d, err := f.db.CreateActivityReportDefinition(ctx, f.scope, input)
	if err != nil {
		t.Fatal(err)
	}
	again, err := f.db.CreateActivityReportDefinition(ctx, f.scope, ActivityReportDefinitionInput{RequestKey: "morning", Name: "Morning exchange", Kinds: []string{"DeliveryTransitioned", "FileAccepted"}, WindowSeconds: 86400})
	if err != nil || again.ID != d.ID || again.EventID != d.EventID {
		t.Fatalf("same saved meaning duplicated: %+v %v", again, err)
	}
	if _, err = f.db.CreateActivityReportDefinition(ctx, f.scope, ActivityReportDefinitionInput{RequestKey: "morning", Name: "Changed", Kinds: input.Kinds, WindowSeconds: 86400}); !errors.Is(err, ErrConflict) {
		t.Fatalf("changed meaning reused key: %v", err)
	}
	read, err := f.db.ActivityReportDefinition(ctx, f.scope, d.ID)
	if err != nil || read.Hash != d.Hash || read.Creator != d.Creator {
		t.Fatalf("saved definition changed: %+v %v", read, err)
	}
	page, err := f.db.ActivityReportDefinitions(ctx, f.scope, "", 1)
	if err != nil || len(page.Definitions) != 1 || page.Definitions[0].ID != d.ID || page.Next != "" {
		t.Fatalf("saved definition listing changed: %+v %v", page, err)
	}
	filtered, err := f.db.CreateActivityReportDefinition(ctx, f.scope, ActivityReportDefinitionInput{
		RequestKey: "filtered", Name: "Filtered report", WindowSeconds: 60,
		Actor: secure.NewID(), Resource: secure.NewID(), Kinds: []string{"FileAccepted"},
	})
	if err != nil || !ValidID(filtered.Actor) || !ValidID(filtered.Resource) {
		t.Fatalf("exact actor and resource filters were refused: %+v %v", filtered, err)
	}
	request, err := f.db.ResolveActivityReportDefinition(ctx, f.scope, d.ID)
	if err != nil {
		t.Fatal(err)
	}
	from, _ := time.Parse(time.RFC3339Nano, request.From)
	until, _ := time.Parse(time.RFC3339Nano, request.Until)
	if until.Sub(from) != 24*time.Hour || until.After(time.Now().Add(time.Second)) {
		t.Fatalf("saved run did not freeze a current bounded window: %+v", request)
	}
	var count int
	tx, err := f.db.Begin(ctx, f.scope)
	if err != nil {
		t.Fatal(err)
	}
	if err = tx.Tx.QueryRow(ctx, `SELECT count(*) FROM events WHERE tenant_id=$1 AND partner_id=$2 AND resource_id=$3 AND kind='ActivityReportDefinitionSaved'`, f.scope.Tenant, f.scope.Partner, d.ID).Scan(&count); err != nil || count != 1 {
		t.Fatalf("idempotent save emitted duplicate journal event: %d %v", count, err)
	}
	_ = tx.Tx.Rollback(ctx)
	otherToken := filepath.Join(t.TempDir(), "other.token")
	if err = secure.WriteToken(otherToken); err != nil {
		t.Fatal(err)
	}
	if err = ProvisionPolicy(ctx, f.adminPath, f.scope.Tenant, f.scope.Partner, otherToken, []string{"audit_read"}, "/"); err != nil {
		t.Fatal(err)
	}
	secret, err := secure.ReadSecret(otherToken, 64)
	if err != nil {
		t.Fatal(err)
	}
	other := Scope{Tenant: f.scope.Tenant, Partner: f.scope.Partner, TokenHash: secure.Digest(secret.Bytes)}
	secret.Close()
	if _, err = f.db.ActivityReportDefinition(ctx, other, d.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("other actor read saved definition: %v", err)
	}
	if _, err = f.db.ResolveActivityReportDefinition(ctx, other, d.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("other actor ran saved definition: %v", err)
	}
	foreign := Scope{Tenant: secure.NewID(), Partner: secure.NewID(), TokenHash: f.scope.TokenHash}
	if _, err = f.db.ActivityReportDefinition(ctx, foreign, d.ID); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("other tenant read saved definition: %v", err)
	}
	partialToken := filepath.Join(t.TempDir(), "partial.token")
	if err = secure.WriteToken(partialToken); err != nil {
		t.Fatal(err)
	}
	if err = ProvisionPolicy(ctx, f.adminPath, f.scope.Tenant, f.scope.Partner, partialToken, []string{"audit_read"}, "/restricted"); err != nil {
		t.Fatal(err)
	}
	partialSecret, err := secure.ReadSecret(partialToken, 64)
	if err != nil {
		t.Fatal(err)
	}
	partial := Scope{Tenant: f.scope.Tenant, Partner: f.scope.Partner, TokenHash: secure.Digest(partialSecret.Bytes)}
	partialSecret.Close()
	if _, err = f.db.CreateActivityReportDefinition(ctx, partial, ActivityReportDefinitionInput{RequestKey: "not-root", Name: "Not root", WindowSeconds: 60, Kinds: []string{"FileAccepted"}}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("narrow root saved a partner-wide report: %v", err)
	}
}

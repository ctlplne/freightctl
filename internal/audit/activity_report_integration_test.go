//go:build integration

package audit

import (
	"errors"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
)

func TestActivityReportCountsExactImmutableEventsUnderAuditAuthority(t *testing.T) {
	f := fixture(t)
	identity, err := f.db.Identity(f.ctx, f.scope)
	if err != nil {
		t.Fatal(err)
	}
	resource := secure.NewID()
	at := time.Now().UTC().Truncate(time.Microsecond)
	tx, err := f.db.Begin(f.ctx, f.scope)
	if err != nil {
		t.Fatal(err)
	}
	for i, kind := range []string{"ReportFixtureA", "ReportFixtureA", "ReportFixtureB"} {
		otherResource := resource
		if i == 2 {
			otherResource = secure.NewID()
		}
		_, err = tx.Tx.Exec(f.ctx, `INSERT INTO events(tenant_id,partner_id,event_id,actor_id,kind,resource_id,payload,happened_at) VALUES($1,$2,$3,$4,$5,$6,'{"secret":"report-private-sentinel"}',$7)`, f.scope.Tenant, f.scope.Partner, secure.NewID(), identity.Actor, kind, otherResource, at)
		if err != nil {
			tx.Tx.Rollback(f.ctx)
			t.Fatal(err)
		}
	}
	if err = tx.Tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	r := store.ActivityReportRequest{From: at.Format(time.RFC3339Nano), Until: at.Add(time.Microsecond).Format(time.RFC3339Nano), Kinds: []string{"ReportFixtureA", "ReportFixtureB"}}
	report, err := f.db.ActivityReport(f.ctx, f.scope, r)
	if err != nil || report.Total != 3 || len(report.Counts) != 2 || report.Counts[0].Kind != "ReportFixtureA" || report.Counts[0].Count != 2 || report.Counts[1].Kind != "ReportFixtureB" || report.Counts[1].Count != 1 {
		t.Fatal("wrong activity totals", report, err)
	}
	history := store.AuditHistoryRequest{From: r.From, Until: r.Until, Kinds: r.Kinds, Limit: 2}
	seen := map[string]int64{}
	for {
		page, err := f.db.SearchAuditHistory(f.ctx, f.scope, history)
		if err != nil {
			t.Fatal("independent history verification failed", err)
		}
		for _, event := range page.Events {
			seen[event.Kind]++
		}
		if page.Next == "" {
			break
		}
		history.After = page.Next
	}
	if seen["ReportFixtureA"] != report.Counts[0].Count || seen["ReportFixtureB"] != report.Counts[1].Count {
		t.Fatal("independent history did not match report")
	}
	r.Resource = resource
	report, err = f.db.ActivityReport(f.ctx, f.scope, r)
	if err != nil || report.Total != 2 || len(report.Counts) != 2 || report.Counts[0].Count != 2 || report.Counts[1].Count != 0 {
		t.Fatal("resource scope changed", report, err)
	}
	other, err := f.db.ActivityReport(f.ctx, f.other, r)
	if err != nil || other.Total != 0 {
		t.Fatal("cross-tenant report disclosed events", other, err)
	}
	r.Actor = secure.NewID()
	filtered, err := f.db.ActivityReport(f.ctx, f.scope, r)
	if err != nil || filtered.Total != 0 {
		t.Fatal("exact actor filter disclosed events", filtered, err)
	}
	r.Actor = ""
	reader := store.Scope{Tenant: f.scope.Tenant, Partner: f.scope.Partner, TokenHash: secure.Digest([]byte(secure.NewID()))}
	if _, err = f.db.ActivityReport(f.ctx, reader, r); !errors.Is(err, store.ErrUnauthorized) {
		t.Fatal("unrecognized reader acquired report", err)
	}
	root, err := f.db.Begin(f.ctx, f.scope)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = root.ApplyPathCommand(f.ctx, "report-confined-directory", store.PathCommand{Operation: "mkdir", Path: "/confined"}, 1000); err != nil {
		root.Tx.Rollback(f.ctx)
		t.Fatal(err)
	}
	if err = root.Tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	actor, hash := secure.NewID(), secure.Digest([]byte(secure.NewID()))
	policy := store.AccountPolicy{Label: "confined report reader", Root: "/confined", Permissions: []string{"read", "list", "audit_read"}}
	if _, err = f.db.ChangeAccount(f.ctx, f.scope, "report-reader-"+actor, store.AccountCommand{Operation: "create", ID: actor, CredentialHash: hash, Policy: &policy}); err != nil {
		t.Fatal(err)
	}
	reader.TokenHash = hash
	if _, err = f.db.ActivityReport(f.ctx, reader, r); !errors.Is(err, store.ErrForbidden) {
		t.Fatal("confined reader acquired whole-partner report", err)
	}
}

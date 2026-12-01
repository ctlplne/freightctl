//go:build integration

package audit

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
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

func TestSignedActivityReportRecountsExactSnapshotWithStockOpenSSL(t *testing.T) {
	f := fixture(t)
	identity, err := f.db.Identity(f.ctx, f.scope)
	if err != nil {
		t.Fatal(err)
	}
	at := time.Now().UTC().Truncate(time.Microsecond)
	tx, err := f.db.Begin(f.ctx, f.scope)
	if err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"SignedReportA", "SignedReportA", "SignedReportB"} {
		_, err = tx.Tx.Exec(f.ctx, `INSERT INTO events(tenant_id,partner_id,event_id,actor_id,kind,resource_id,payload,happened_at) VALUES($1,$2,$3,$4,$5,$6,'{"secret":"signed-report-private"}',$7)`, f.scope.Tenant, f.scope.Partner, secure.NewID(), identity.Actor, kind, secure.NewID(), at)
		if err != nil {
			tx.Tx.Rollback(f.ctx)
			t.Fatal(err)
		}
	}
	if err = tx.Tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	r := store.ActivityReportRequest{From: at.Format(time.RFC3339Nano), Until: at.Add(time.Microsecond).Format(time.RFC3339Nano), Kinds: []string{"SignedReportB", "SignedReportZero", "SignedReportA"}}
	service := &Service{DB: f.db, KeyFile: f.key}
	envelope, err := service.ExportActivityReport(f.ctx, f.scope, r)
	if err != nil {
		t.Fatal(err)
	}
	var snapshot store.ActivityReportSnapshot
	if json.Unmarshal(envelope.Payload, &snapshot) != nil || envelope.Format != secure.ActivityReportFormat || snapshot.Format != envelope.Format || snapshot.Report.Total != 3 || len(snapshot.Events) != 3 || snapshot.Report.Counts[0].Count != 2 || snapshot.Report.Counts[1].Count != 1 || snapshot.Report.Counts[2].Count != 0 || bytes.Contains(envelope.Payload, []byte("signed-report-private")) {
		t.Fatal("signed report counts, format or payload privacy changed")
	}
	directory := t.TempDir()
	write := func(name string, value any) string {
		wire, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(directory, name)
		if err = os.WriteFile(path, wire, 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	artifact := write("report.json", envelope)
	selectors := write("request.json", r)
	verify := func(path string) ([]byte, error) {
		return exec.CommandContext(f.ctx, "python3", "../../scripts/verify-audit.py", "--export", path, "--trusted-key", f.public, "--tenant", f.scope.Tenant, "--partner", f.scope.Partner, "--report-request", selectors).CombinedOutput()
	}
	if output, err := verify(artifact); err != nil || !bytes.Contains(output, []byte(`"verified": true`)) {
		t.Fatal("stock OpenSSL report verification failed", err, string(output))
	}
	wrongFormatProof, err := exec.CommandContext(f.ctx, "python3", "../../scripts/verify-audit.py", "--export", artifact, "--trusted-key", f.public, "--tenant", f.scope.Tenant, "--partner", f.scope.Partner).CombinedOutput()
	if err == nil || !bytes.Contains(wrongFormatProof, []byte(`"verified": false`)) {
		t.Fatal("report was accepted as an ordinary full audit snapshot", err, string(wrongFormatProof))
	}
	wrong := r
	wrong.Kinds = []string{"SignedReportB"}
	write("request.json", wrong)
	if output, err := verify(artifact); err == nil || !bytes.Contains(output, []byte(`"verified": false`)) {
		t.Fatal("trusted selector change was accepted", err, string(output))
	}
	write("request.json", r)
	mutated := *envelope
	mutated.Payload = append([]byte{}, envelope.Payload...)
	mutated.Payload = bytes.Replace(mutated.Payload, []byte(`"total":3`), []byte(`"total":2`), 1)
	if output, err := verify(write("tampered.json", mutated)); err == nil || !bytes.Contains(output, []byte(`"verified": false`)) {
		t.Fatal("tampered signed count was accepted", err, string(output))
	}
	if _, err = (&Service{DB: f.db, KeyFile: f.key, MaxEvents: 2}).ExportActivityReport(f.ctx, f.scope, r); !errors.Is(err, store.ErrLimit) {
		t.Fatal("overlarge report was partially exported", err)
	}
	foreign, err := service.ExportActivityReport(f.ctx, f.other, r)
	if err != nil {
		t.Fatal(err)
	}
	var foreignSnapshot store.ActivityReportSnapshot
	if json.Unmarshal(foreign.Payload, &foreignSnapshot) != nil || foreignSnapshot.Report.Tenant != f.other.Tenant || foreignSnapshot.Report.Total != 0 || len(foreignSnapshot.Events) != 0 {
		t.Fatal("signed export crossed the tenant boundary")
	}
	events, err := f.db.Events(f.ctx, f.scope)
	if err != nil {
		t.Fatal(err)
	}
	prepared := 0
	for _, event := range events {
		if event.Kind == "ActivityReportSnapshotPrepared" {
			prepared++
			if event.ResourceID != snapshot.ID || !bytes.Contains(event.Payload, []byte(secure.Digest(envelope.Payload))) {
				t.Fatal("preparation event does not bind the signed bytes")
			}
		}
	}
	if prepared != 1 {
		t.Fatal("only the complete report should have preparation evidence", prepared)
	}
	legacy, err := service.Export(f.ctx, f.scope)
	if err != nil {
		t.Fatal(err)
	}
	legacyPath := write("full-audit.json", legacy)
	legacyProof, err := exec.CommandContext(f.ctx, "python3", "../../scripts/verify-audit.py", "--export", legacyPath, "--trusted-key", f.public, "--tenant", f.scope.Tenant, "--partner", f.scope.Partner).CombinedOutput()
	if err != nil || !bytes.Contains(legacyProof, []byte(`"verified": true`)) {
		t.Fatal("existing full audit verifier changed", err, string(legacyProof))
	}
}

func TestSignedActivityReportRechecksLiveAuthorityBeforeDisclosure(t *testing.T) {
	f := fixture(t)
	now := time.Now().UTC().Truncate(time.Microsecond)
	request := store.ActivityReportRequest{From: now.Add(-time.Second).Format(time.RFC3339Nano), Until: now.Add(time.Second).Format(time.RFC3339Nano), Kinds: []string{"FileAccepted"}}
	service := &Service{DB: f.db, KeyFile: f.key}
	service.signReport = func(path string, payload []byte, format string) (*secure.SignedAudit, error) {
		envelope, err := secure.SignAuditPayloadFormat(path, payload, format)
		if err != nil {
			return nil, err
		}
		_, err = f.admin.Exec(f.ctx, `UPDATE credentials SET revoked_at=clock_timestamp() WHERE tenant_id=$1 AND partner_id=$2`, f.scope.Tenant, f.scope.Partner)
		return envelope, err
	}
	if envelope, err := service.ExportActivityReport(f.ctx, f.scope, request); envelope != nil || !errors.Is(err, store.ErrUnauthorized) {
		t.Fatal("revoked report was disclosed", err)
	}
}

func TestSignedActivityReportRequiresPreparationJournal(t *testing.T) {
	f := fixture(t)
	now := time.Now().UTC().Truncate(time.Microsecond)
	request := store.ActivityReportRequest{From: now.Add(-time.Second).Format(time.RFC3339Nano), Until: now.Add(time.Second).Format(time.RFC3339Nano), Kinds: []string{"FileAccepted"}}
	service := &Service{DB: f.db, KeyFile: f.key}
	service.signReport = func(path string, payload []byte, format string) (*secure.SignedAudit, error) {
		envelope, err := secure.SignAuditPayloadFormat(path, payload, format)
		if err != nil {
			return nil, err
		}
		_, err = f.admin.Exec(f.ctx, `REVOKE INSERT ON events FROM freightctl_runtime`)
		return envelope, err
	}
	if envelope, err := service.ExportActivityReport(f.ctx, f.scope, request); envelope != nil || err == nil {
		t.Fatal("unrecorded report was disclosed", err)
	}
}

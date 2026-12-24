//go:build integration

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/audit"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/jackc/pgx/v5"
)

func TestActivityReportCLIRecountsScopedEventsAgainstHistory(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	adminRef, runtimeRef := os.Getenv("FREIGHTCTL_TEST_ADMIN_FILE"), os.Getenv("FREIGHTCTL_TEST_RUNTIME_FILE")
	if adminRef == "" || runtimeRef == "" {
		t.Fatal("real PostgreSQL references required")
	}
	secret, err := secure.ReadSecret(adminRef, 4096)
	if err != nil {
		t.Fatal(err)
	}
	admin, err := pgx.Connect(ctx, string(secret.Bytes))
	secret.Close()
	if err != nil {
		t.Fatal("cannot open fixture admin reference")
	}
	database := "freightctl_report_" + strings.ReplaceAll(secure.NewID(), "-", "")
	if _, err = admin.Exec(ctx, "CREATE DATABASE "+pgx.Identifier{database}.Sanitize()); err != nil {
		admin.Close(ctx)
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanup, stop := context.WithTimeout(context.Background(), 10*time.Second)
		defer stop()
		if _, err := admin.Exec(cleanup, "DROP DATABASE "+pgx.Identifier{database}.Sanitize()+" WITH (FORCE)"); err != nil {
			t.Error(err)
		}
		admin.Close(cleanup)
	})
	refs := make([]string, 0, 2)
	for _, original := range []string{adminRef, runtimeRef} {
		value, err := secure.ReadSecret(original, 4096)
		if err != nil {
			t.Fatal(err)
		}
		dsn, err := url.Parse(string(value.Bytes))
		value.Close()
		if err != nil {
			t.Fatal("invalid fixture reference")
		}
		dsn.Path = "/" + database
		path := filepath.Join(t.TempDir(), "database.dsn")
		if err = os.WriteFile(path, []byte(dsn.String()), 0600); err != nil {
			t.Fatal(err)
		}
		refs = append(refs, path)
	}
	if err = store.Migrate(ctx, refs[0], filepath.Join(filepath.Dir(adminRef), "pg-runtime-password")); err != nil {
		t.Fatal(err)
	}
	token := filepath.Join(t.TempDir(), "report.token")
	if err = secure.WriteToken(token); err != nil {
		t.Fatal(err)
	}
	scope := store.Scope{Tenant: secure.NewID(), Partner: secure.NewID()}
	if err = store.Provision(ctx, refs[0], scope.Tenant, scope.Partner, token); err != nil {
		t.Fatal(err)
	}
	value, err := secure.ReadSecret(token, 64)
	if err != nil {
		t.Fatal(err)
	}
	scope.TokenHash = secure.Digest(value.Bytes)
	value.Close()
	db, err := store.Open(ctx, refs[1])
	if err != nil {
		t.Fatal(err)
	}
	defer db.Pool.Close()
	identity, err := db.Identity(ctx, scope)
	if err != nil {
		t.Fatal(err)
	}
	at := time.Now().UTC().Truncate(time.Microsecond)
	tx, err := db.Begin(ctx, scope)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		_, err = tx.Tx.Exec(ctx, `INSERT INTO events(tenant_id,partner_id,event_id,actor_id,kind,resource_id,payload,happened_at) VALUES($1,$2,$3,$4,'ActivityReportCLI',$5,'{"secret":"cli-private-sentinel"}',$6)`, scope.Tenant, scope.Partner, secure.NewID(), identity.Actor, secure.NewID(), at)
		if err != nil {
			tx.Tx.Rollback(ctx)
			t.Fatal(err)
		}
	}
	if err = tx.Tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	r := store.ActivityReportRequest{From: at.Format(time.RFC3339Nano), Until: at.Add(time.Microsecond).Format(time.RFC3339Nano), Kinds: []string{"ActivityReportCLI"}}
	file := filepath.Join(t.TempDir(), "selectors.json")
	wire, _ := json.Marshal(r)
	if err = os.WriteFile(file, wire, 0600); err != nil {
		t.Fatal(err)
	}
	o := auditHistoryOptions{DSN: refs[1], Token: token, Tenant: scope.Tenant, Partner: scope.Partner, Input: file}
	var out bytes.Buffer
	if err = runActivityReport(ctx, o, &out); err != nil {
		t.Fatal(err)
	}
	var report store.ActivityReportResult
	if json.Unmarshal(out.Bytes(), &report) != nil || report.Total != 2 || len(report.Counts) != 1 || report.Counts[0].Count != 2 || report.Reader != identity.Actor || bytes.Contains(out.Bytes(), []byte("cli-private-sentinel")) {
		t.Fatal("CLI report count, scope or privacy changed")
	}
	history := store.AuditHistoryRequest{From: r.From, Until: r.Until, Kinds: r.Kinds, Limit: 100}
	wire, _ = json.Marshal(history)
	if err = os.WriteFile(file, wire, 0600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err = runAuditHistory(ctx, o, &out); err != nil {
		t.Fatal(err)
	}
	var page store.AuditHistoryPage
	if json.Unmarshal(out.Bytes(), &page) != nil || len(page.Events) != int(report.Total) {
		t.Fatal("independent CLI history disagreed")
	}
	key, public := filepath.Join(t.TempDir(), "audit.key"), filepath.Join(t.TempDir(), "audit.pub")
	if err = secure.GenerateAuditIdentity(key, public); err != nil {
		t.Fatal(err)
	}
	wire, _ = json.Marshal(r)
	if err = os.WriteFile(file, wire, 0600); err != nil {
		t.Fatal(err)
	}
	output := filepath.Join(t.TempDir(), "signed-report.json")
	if err = runActivityReportExport(ctx, o, key, 1, 8<<20, output); !errors.Is(err, store.ErrLimit) {
		t.Fatal("CLI signed export accepted a partial result", err)
	}
	if _, err = os.Lstat(output); !os.IsNotExist(err) {
		t.Fatal("failed CLI export created an artifact", err)
	}
	if err = runActivityReportExport(ctx, o, key, 100, 8<<20, output); err != nil {
		t.Fatal(err)
	}
	exported, err := os.ReadFile(output)
	if err != nil {
		t.Fatal(err)
	}
	var envelope secure.SignedAudit
	var snapshot store.ActivityReportSnapshot
	if json.Unmarshal(exported, &envelope) != nil || json.Unmarshal(envelope.Payload, &snapshot) != nil || envelope.Format != secure.ActivityReportFormat || snapshot.Report.Total != 2 || len(snapshot.Events) != 2 || bytes.Contains(exported, []byte("cli-private-sentinel")) {
		t.Fatal("CLI signed artifact changed scope, count or payload privacy")
	}
	if err = runActivityReportExport(ctx, o, key, 100, 8<<20, output); err == nil {
		t.Fatal("CLI signed export overwrote the existing artifact")
	}
	commandOutput := filepath.Join(t.TempDir(), "command-report.json")
	if err = run([]string{"audit-report-export", "--dsn-file", refs[1], "--token-file", token,
		"--tenant", scope.Tenant, "--partner", scope.Partner, "--request-file", file,
		"--audit-key-file", key, "--output", commandOutput}); err != nil {
		t.Fatal("CLI command did not export", err)
	}
	commandWire, err := os.ReadFile(commandOutput)
	if err != nil || json.Unmarshal(commandWire, &envelope) != nil || json.Unmarshal(envelope.Payload, &snapshot) != nil || snapshot.Report.Total != 2 {
		t.Fatal("CLI command signed the wrong event set", err)
	}
	definition := store.ActivityReportDefinitionInput{RequestKey: "saved-cli", Name: "Saved CLI", WindowSeconds: 3600, Kinds: []string{"ActivityReportCLI", "SavedZero"}}
	wire, _ = json.Marshal(definition)
	if err = os.WriteFile(file, wire, 0600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err = runActivityReportDefinition(ctx, "audit-report-definition-save", o, "", "", 20, "", 100, 8<<20, "", &out); err != nil {
		t.Fatal(err)
	}
	var saved store.ActivityReportDefinition
	if json.Unmarshal(out.Bytes(), &saved) != nil || !store.ValidID(saved.ID) {
		t.Fatal("CLI did not save a durable report definition")
	}
	out.Reset()
	if err = runActivityReportDefinition(ctx, "audit-report-definition-list", o, "", "", 20, "", 100, 8<<20, "", &out); err != nil {
		t.Fatal(err)
	}
	var savedPage store.ActivityReportDefinitionPage
	if json.Unmarshal(out.Bytes(), &savedPage) != nil || len(savedPage.Definitions) != 1 || savedPage.Definitions[0].ID != saved.ID {
		t.Fatal("CLI list did not return the owned report definition")
	}
	savedOutput := filepath.Join(t.TempDir(), "saved-report.json")
	if err = run([]string{"audit-report-definition-export", "--dsn-file", refs[1], "--token-file", token,
		"--tenant", scope.Tenant, "--partner", scope.Partner, "--report-definition-id", saved.ID,
		"--audit-key-file", key, "--output", savedOutput}); err != nil {
		t.Fatal("CLI command did not run saved definition", err)
	}
	savedWire, err := os.ReadFile(savedOutput)
	if err != nil || json.Unmarshal(savedWire, &envelope) != nil || json.Unmarshal(envelope.Payload, &snapshot) != nil || snapshot.Report.Total != 2 || snapshot.Report.Counts[1].Count != 0 || bytes.Contains(savedWire, []byte("cli-private-sentinel")) {
		t.Fatal("saved CLI export changed counts or leaked payload", err)
	}
	selectorsWire, err := os.ReadFile(savedOutput + ".selectors.json")
	var savedSelectors store.ActivityReportRequest
	if err != nil || json.Unmarshal(selectorsWire, &savedSelectors) != nil || savedSelectors.From != snapshot.Report.From || savedSelectors.Until != snapshot.Report.Until || len(savedSelectors.Kinds) != 2 {
		t.Fatal("saved CLI export omitted exact independently verifiable selectors", err)
	}
	verifier := exec.CommandContext(ctx, "python3", "../../scripts/verify-audit.py", "--export", savedOutput,
		"--trusted-key", public, "--tenant", scope.Tenant, "--partner", scope.Partner,
		"--report-request", savedOutput+".selectors.json")
	if proof, err := verifier.CombinedOutput(); err != nil || !bytes.Contains(proof, []byte("verified")) {
		t.Fatalf("stock OpenSSL independent saved report verification failed: %v %s", err, proof)
	}

	// Unattended schedule: the CLI worker signs the leased due window, then the
	// retained bytes and their selectors are exported for stock OpenSSL.
	// The due instant closes a window that contains both fixture events.
	due := at.Truncate(time.Second).Add(time.Second)
	time.Sleep(time.Until(due) + 50*time.Millisecond)
	plan := store.ActivityReportScheduleInput{RequestKey: "cli-schedule", DefinitionID: saved.ID, FirstDue: due.Format(time.RFC3339), EverySeconds: 3600, GraceSeconds: 300}
	wire, _ = json.Marshal(plan)
	if err = os.WriteFile(file, wire, 0600); err != nil {
		t.Fatal(err)
	}
	so := reportScheduleOptions{auditHistoryOptions: o, Limit: 20, MaxEvents: 100, MaxBytes: 8 << 20, Poll: time.Second, Lease: 30 * time.Second, MaxPolls: 1}
	out.Reset()
	if err = runActivityReportSchedule(ctx, "audit-report-schedule-create", so, &out); err != nil {
		t.Fatal(err)
	}
	var schedule store.ActivityReportSchedule
	if json.Unmarshal(out.Bytes(), &schedule) != nil || !store.ValidID(schedule.ID) || schedule.State != "active" || !schedule.NextDue.Equal(due) {
		t.Fatalf("CLI did not create the schedule: %s", out.Bytes())
	}
	out.Reset()
	if err = runActivityReportSchedule(ctx, "audit-report-schedule-work", so, &out); !errors.Is(err, audit.ErrUnconfigured) || out.Len() != 0 {
		t.Fatalf("worker without signing identity started: %v %s", err, out.Bytes())
	}
	so.Key = key
	out.Reset()
	if err = runActivityReportSchedule(ctx, "audit-report-schedule-work", so, &out); err != nil {
		t.Fatal(err)
	}
	lines := bytes.Split(bytes.TrimSpace(out.Bytes()), []byte("\n"))
	var completed audit.ScheduledReportOutcome
	if len(lines) != 2 || json.Unmarshal(lines[1], &completed) != nil || completed.State != "completed" || completed.ScheduleID != schedule.ID || completed.Due == nil || !completed.Due.Equal(due) || completed.NextDue != nil || completed.Total != 2 {
		t.Fatalf("CLI worker did not sign exactly one due window: %s", out.Bytes())
	}
	out.Reset()
	if err = runActivityReportSchedule(ctx, "audit-report-schedule-work", so, &out); err != nil || bytes.Count(out.Bytes(), []byte("\n")) != 1 {
		t.Fatalf("second worker pass repeated a signed run: %v %s", err, out.Bytes())
	}
	scheduledOutput := filepath.Join(t.TempDir(), "scheduled-report.json")
	if err = run([]string{"audit-report-schedule-result-export", "--dsn-file", refs[1], "--token-file", token,
		"--tenant", scope.Tenant, "--partner", scope.Partner, "--report-schedule-id", schedule.ID,
		"--report-due", due.Add(time.Second).Format(time.RFC3339), "--output", scheduledOutput}); !errors.Is(err, store.ErrNotFound) {
		t.Fatal("export invented a result for an unscheduled instant", err)
	}
	if err = run([]string{"audit-report-schedule-result-export", "--dsn-file", refs[1], "--token-file", token,
		"--tenant", scope.Tenant, "--partner", scope.Partner, "--report-schedule-id", schedule.ID,
		"--report-due", due.Format(time.RFC3339), "--output", scheduledOutput}); err != nil {
		t.Fatal("CLI did not export the retained scheduled result", err)
	}
	scheduledWire, err := os.ReadFile(scheduledOutput)
	if err != nil || json.Unmarshal(scheduledWire, &envelope) != nil || json.Unmarshal(envelope.Payload, &snapshot) != nil || snapshot.Report.Total != 2 || bytes.Contains(scheduledWire, []byte("cli-private-sentinel")) {
		t.Fatal("scheduled export changed counts or leaked payload", err)
	}
	verifier = exec.CommandContext(ctx, "python3", "../../scripts/verify-audit.py", "--export", scheduledOutput,
		"--trusted-key", public, "--tenant", scope.Tenant, "--partner", scope.Partner,
		"--report-request", scheduledOutput+".selectors.json")
	if proof, err := verifier.CombinedOutput(); err != nil || !bytes.Contains(proof, []byte(`"verified": true`)) {
		t.Fatalf("stock OpenSSL scheduled report verification failed: %v %s", err, proof)
	}
	if err = run([]string{"audit-report-schedule-result-export", "--dsn-file", refs[1], "--token-file", token,
		"--tenant", scope.Tenant, "--partner", scope.Partner, "--report-schedule-id", schedule.ID,
		"--report-due", due.Format(time.RFC3339), "--output", scheduledOutput}); err == nil {
		t.Fatal("scheduled export overwrote an existing artifact")
	}
	so.ID, so.Revision = schedule.ID, schedule.Revision
	out.Reset()
	if err = runActivityReportSchedule(ctx, "audit-report-schedule-pause", so, &out); !errors.Is(err, store.ErrRevision) {
		t.Fatalf("pause accepted a stale revision: %v", err)
	}
	out.Reset()
	if err = runActivityReportSchedule(ctx, "audit-report-schedule-status", so, &out); err != nil || json.Unmarshal(out.Bytes(), &schedule) != nil || !schedule.NextDue.Equal(due.Add(time.Hour)) {
		t.Fatalf("status did not show the advanced due: %v %s", err, out.Bytes())
	}
	so.Revision = schedule.Revision
	out.Reset()
	if err = runActivityReportSchedule(ctx, "audit-report-schedule-pause", so, &out); err != nil || json.Unmarshal(out.Bytes(), &schedule) != nil || schedule.State != "paused" {
		t.Fatalf("pause: %v %s", err, out.Bytes())
	}
	out.Reset()
	if err = runActivityReportSchedule(ctx, "audit-report-schedule-list", so, &out); err != nil || !bytes.Contains(out.Bytes(), []byte(schedule.ID)) {
		t.Fatalf("list: %v %s", err, out.Bytes())
	}
	out.Reset()
	if err = runAttention(ctx, o, time.Hour, "", 0, &out, io.Discard); err != nil {
		t.Fatal(err)
	}
	var attention store.Attention
	if json.Unmarshal(out.Bytes(), &attention) != nil || attention.Horizon != 3600 || len(attention.Sections) != 12 {
		t.Fatalf("CLI attention: %s", out.Bytes())
	}
	for _, section := range attention.Sections {
		// The schedule is paused and its only window was signed: nothing is owed.
		if strings.HasPrefix(section.Kind, "report_") && (!section.Visible || len(section.Items) != 0) {
			t.Fatalf("CLI attention section %s: %s", section.Kind, out.Bytes())
		}
	}
	if err = runAttention(ctx, o, time.Minute, "", 0, &out, io.Discard); !errors.Is(err, store.ErrLimit) {
		t.Fatalf("short horizon accepted: %v", err)
	}
}

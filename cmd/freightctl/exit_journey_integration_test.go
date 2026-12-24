//go:build integration && (linux || darwin)

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/calendar"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/delivery"
	"github.com/ctlplne/freightctl/internal/portability"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/ctlplne/freightctl/internal/workflow"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// exitInstallation is one clean installation made the way an operator makes
// one: a new database migrated by init, then the first-run plan and setup
// (setup-plan and setup), whose first administrator holds tenant directory
// authority.
type exitInstallation struct {
	adminDSN, runtimeDSN, storage, token string
	scope                                store.Scope
	db                                   *store.Store
	custody                              *custody.Service
	flows                                *workflow.Service
}

func cleanExitInstallation(t *testing.T, ctx context.Context, adminRef, runtimeRef, dir, name string) *exitInstallation {
	t.Helper()
	read := func(ref string) string {
		secret, err := secure.ReadSecret(ref, 4096)
		if err != nil {
			t.Fatal(err)
		}
		defer secret.Close()
		return string(secret.Bytes)
	}
	control, err := pgxpool.New(ctx, read(adminRef))
	if err != nil {
		t.Fatal("cannot open the deployment database reference")
	}
	defer control.Close()
	database := "freightctl_exit_" + strings.ReplaceAll(secure.NewID(), "-", "")
	if _, err = control.Exec(ctx, "CREATE DATABASE "+pgx.Identifier{database}.Sanitize()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanup, err := pgxpool.New(context.Background(), read(adminRef))
		if err != nil {
			t.Error(err)
			return
		}
		defer cleanup.Close()
		if _, err = cleanup.Exec(context.Background(), "DROP DATABASE "+pgx.Identifier{database}.Sanitize()+" WITH (FORCE)"); err != nil {
			t.Error(err)
		}
	})
	in := &exitInstallation{}
	for i, ref := range []string{adminRef, runtimeRef} {
		u, err := url.Parse(read(ref))
		if err != nil {
			t.Fatal("invalid database reference")
		}
		u.Path = "/" + database
		path := filepath.Join(dir, name+[]string{"-admin.dsn", "-runtime.dsn"}[i])
		if err = os.WriteFile(path, []byte(u.String()), 0o600); err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			in.adminDSN = path
		} else {
			in.runtimeDSN = path
		}
	}
	// init, then the first-run plan and setup.
	if err = store.Migrate(ctx, in.adminDSN, filepath.Join(filepath.Dir(adminRef), "pg-runtime-password")); err != nil {
		t.Fatal("init", err)
	}
	plan := filepath.Join(dir, name+"-setup.json")
	in.token, in.storage = filepath.Join(dir, name+"-first-admin.token"), filepath.Join(dir, name+"-custody")
	if err = prepareSetup(plan, in.token, in.storage, "Exit journey "+name, "Control", "First administrator", true); err != nil {
		t.Fatal("setup-plan", err)
	}
	result, err := applySetup(ctx, in.adminDSN, plan)
	if err != nil {
		t.Fatal("setup", err)
	}
	secret, err := secure.ReadSecret(in.token, 64)
	if err != nil {
		t.Fatal(err)
	}
	in.scope = store.Scope{Tenant: result.Tenant, Partner: result.Partner, TokenHash: secure.Digest(secret.Bytes)}
	secret.Close()
	if in.db, err = store.Open(ctx, in.runtimeDSN); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(in.db.Pool.Close)
	disk, err := custody.OpenExisting(in.storage)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { disk.Close() })
	in.custody = &custody.Service{DB: in.db, Disk: disk, MaxFile: 8 << 20, MaxStored: 64 << 20, NamespaceMaxEntries: 1000}
	in.flows = &workflow.Service{Custody: in.custody}
	return in
}

func (in *exitInstallation) selectors() []string {
	return []string{"-tenant", in.scope.Tenant, "-partner", in.scope.Partner, "-token-file", in.token, "-dsn-file", in.runtimeDSN, "-storage", in.storage}
}

// TestExitJourneyMovesAWorkspaceToACleanInstallation walks journey 12 as
// one assisted run. A clean source installation (a new database, init, the
// first-run plan and setup) does ordinary work: an account and a registered
// partner, folders and files with an account's own private file, a
// connection to a task-owned stock OpenSSH receiver, an approved delivery
// workflow that ran, an active schedule for it, and a direct delivery. Its
// operator then leaves with
// the ordinary exit commands: the estate, file bundles with history, the
// delivery receipts, the run histories and a segmented signed audit export,
// each checked with stock tools (tar, SHA-256, estate-verify and stock
// OpenSSL against the separately kept audit key). A second clean
// installation restores the estate and the files with their owners, keeps
// the receipts and histories as evidence, approves the restored workflow
// and runs it: the same stock receiver gets the same bytes, signed in with
// the destination's own new client key. The schedule waits for that
// approval; the same estate-restore run again then restores it, and once
// activated it runs at its time and sends the bytes once more, again with
// the destination's key. Each step's time is recorded in a protected
// journey record.
func TestExitJourneyMovesAWorkspaceToACleanInstallation(t *testing.T) {
	ctx := context.Background()
	adminRef, runtimeRef := os.Getenv("FREIGHTCTL_TEST_ADMIN_FILE"), os.Getenv("FREIGHTCTL_TEST_RUNTIME_FILE")
	if adminRef == "" || runtimeRef == "" {
		t.Fatal("real PostgreSQL references are required")
	}
	dir := privateCLIDirectory(t)
	type stepRecord struct {
		Name    string  `json:"name"`
		Seconds float64 `json:"seconds"`
	}
	var steps []stepRecord
	began := time.Now()
	step := func(name string, run func()) {
		t.Helper()
		start := time.Now()
		run()
		steps = append(steps, stepRecord{Name: name, Seconds: time.Since(start).Seconds()})
	}
	artifacts := map[string]any{}
	var scheduleDue time.Time
	digestFile := func(path string) string {
		t.Helper()
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return secure.Digest(data)
	}
	value := func(v any) json.RawMessage {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	hashOf := func(token string) string {
		t.Helper()
		s, err := secure.ReadSecret(token, 64)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		return secure.Digest(s.Bytes)
	}

	var source, destination *exitInstallation
	step("two clean installations (init, setup-plan, setup)", func() {
		source = cleanExitInstallation(t, ctx, adminRef, runtimeRef, dir, "source")
		destination = cleanExitInstallation(t, ctx, adminRef, runtimeRef, dir, "destination")
		// The exchange commands' default settings, on both installations.
		for _, in := range []*exitInstallation{source, destination} {
			in.custody.Exchanges = custody.ExchangeSettings{MaxLifetime: 24 * time.Hour, MaxSenders: 16, MaxOpenViews: 128, MaxEndpoints: 1000}
		}
	})
	sourceKey, sourceKeyPub := filepath.Join(dir, "source-client"), filepath.Join(dir, "source-client.pub")
	destinationKey, destinationKeyPub := filepath.Join(dir, "destination-client"), filepath.Join(dir, "destination-client.pub")
	for _, pair := range [][2]string{{sourceKey, sourceKeyPub}, {destinationKey, destinationKeyPub}} {
		if err := secure.GenerateSSHHostIdentity(pair[0], pair[1]); err != nil {
			t.Fatal(err)
		}
	}
	receiver := startStockSFTPReceiver(t, ctx, sourceKeyPub, destinationKeyPub)
	settlement := []byte("account;amount\n0001;10.00\n0002;20.00\n")
	var aliceID, bobID string
	retentionMinimum, retentionExpiry := int64(24*3600), int64(30*24*3600)
	payrollMost := int64(5_000_000)
	const exitHoldCase = "CASE-2026-0117"
	var wf store.Configuration
	// participant names an account as an exchange participant with its
	// current grant in that installation.
	participant := func(in *exitInstallation, id string) store.ExchangeParticipant {
		t.Helper()
		a, err := in.db.Account(ctx, in.scope, id)
		if err != nil {
			t.Fatal(err)
		}
		return store.ExchangeParticipant{Tenant: in.scope.Tenant, Partner: in.scope.Partner, Actor: id, AuthorityRevision: a.AuthorityRevision, RootPolicyDigest: secure.Digest([]byte(a.Root))}
	}
	var sourceRun store.WorkflowRun
	var payrollPartner *store.Partner
	step("source workload: account, partner, files, connection, workflow run, direct delivery", func() {
		aliceToken := filepath.Join(dir, "alice.token")
		if err := secure.WriteToken(aliceToken); err != nil {
			t.Fatal(err)
		}
		aliceID = secure.NewID()
		if _, err := source.db.ChangeAccount(ctx, source.scope, "exit-alice", store.AccountCommand{Operation: "create", ID: aliceID, CredentialHash: hashOf(aliceToken),
			Policy: &store.AccountPolicy{Label: "alice", Root: "/", Permissions: []string{"list", "read", "write"}}}); err != nil {
			t.Fatal(err)
		}
		page, err := source.db.Partners(ctx, source.scope, "", 100)
		if err != nil {
			t.Fatal(err)
		}
		registered, err := source.db.RegisterPartner(ctx, source.scope, "exit-payroll-partner", store.PartnerCommand{Partner: secure.NewID(), Admin: secure.NewID(),
			Label: "Payroll partner", AdminLabel: "Payroll administrator", Credential: secure.Digest([]byte("exit payroll " + secure.NewID())),
			Permissions: []string{"accounts_manage", "admin", "list", "read", "write"}, ExpectedAuthority: page.Authority, ExpectedTenant: page.TenantRevision})
		if err != nil {
			t.Fatal(err)
		}
		payrollPartner = &registered.Partner
		// The payroll partner may store so much and no more.
		if _, err = source.db.SetPartnerStorageLimit(ctx, source.scope, "exit-payroll-limit", payrollPartner.ID, store.PartnerStorageCommand{MaxBytes: &payrollMost}); err != nil {
			t.Fatal("the payroll partner's storage limit", err)
		}
		// An artifact exchange endpoint: bob may offer artifacts to alice.
		bobToken := filepath.Join(dir, "bob.token")
		if err = secure.WriteToken(bobToken); err != nil {
			t.Fatal(err)
		}
		bobID = secure.NewID()
		if _, err = source.db.ChangeAccount(ctx, source.scope, "exit-bob", store.AccountCommand{Operation: "create", ID: bobID, CredentialHash: hashOf(bobToken),
			Policy: &store.AccountPolicy{Label: "bob", Root: "/", Permissions: []string{"deliver", "list", "read", "write"}}}); err != nil {
			t.Fatal(err)
		}
		limits, _, err := source.custody.ExchangeLimits()
		if err != nil {
			t.Fatal(err)
		}
		if _, err = source.db.RegisterExchangeEndpoint(ctx, source.scope, "exit-endpoint", store.ExchangeEndpointCommand{Operation: "create", ID: secure.NewID(),
			Definition: &store.ExchangeEndpointDefinition{Schema: 1, Profile: "custody-https-poll-v1", Recipient: participant(source, aliceID),
				Senders: []store.ExchangeParticipant{participant(source, bobID)}}}, limits, 1000); err != nil {
			t.Fatal("the source exchange endpoint", err)
		}
		alice := store.Scope{Tenant: source.scope.Tenant, Partner: source.scope.Partner, TokenHash: hashOf(aliceToken)}
		shared := uint32(0o777)
		if _, err = source.custody.PathCommand(ctx, source.scope, "exit-mkdir-payroll", store.PathCommand{Operation: "mkdir", Path: "/payroll", Mode: &shared}); err != nil {
			t.Fatal(err)
		}
		publish := func(scope store.Scope, p string, data []byte, mode uint32) *store.File {
			t.Helper()
			f, _, err := source.custody.AcceptAt(ctx, scope, "exit-"+secure.Digest([]byte(p))[:24], int64(len(data)), secure.Digest(data), bytes.NewReader(data),
				custody.UploadTarget{Path: p, RequireAbsent: true, Mode: &mode})
			if err != nil {
				t.Fatal(p, err)
			}
			return f
		}
		file := publish(source.scope, "/payroll/settlement.csv", settlement, 0o640)
		// A legal hold keeps the settlement file whatever the rule says.
		if _, err = source.db.PlaceLegalHold(ctx, source.scope, "exit-hold", file.ID, exitHoldCase); err != nil {
			t.Fatal("the source legal hold", err)
		}
		// The partner's retention rule: every file kept at least a day, and
		// due for the sweep after thirty.
		if _, err = source.db.SetRetentionPolicy(ctx, source.scope, "exit-retention", store.RetentionPolicyCommand{MinimumSeconds: retentionMinimum,
			ExpireAfterSeconds: &retentionExpiry}); err != nil {
			t.Fatal("the source retention policy", err)
		}
		publish(alice, "/payroll/alice-notes.txt", []byte("alice's private notes\n"), 0o600)
		registeredConnection, err := source.flows.RegisterConnection(ctx, source.scope, "exit-connection", workflow.ConnectionRequest{Address: receiver.address, User: receiver.user,
			Directory: receiver.inbox, HostPublicFile: receiver.hostPublic, KeyFile: sourceKey, KeyPublicFile: sourceKeyPub})
		if err != nil {
			t.Fatal(err)
		}
		var connection workflow.ConnectionView
		if err = json.Unmarshal(registeredConnection.Resource, &connection); err != nil {
			t.Fatal(err)
		}
		drafted, err := source.flows.Draft(ctx, source.scope, "exit-draft", workflow.DraftRequest{Definition: workflow.Definition{Schema: 1, Name: "Nightly settlement", Steps: []workflow.Step{{ID: "send",
			Kind: "sftp.deliver", Connection: workflow.Reference{ID: connection.ID, Version: connection.Version, Hash: connection.Hash}, Filename: "settlement.csv"}}}})
		if err != nil {
			t.Fatal(err)
		}
		if err = json.Unmarshal(drafted.Resource, &wf); err != nil {
			t.Fatal(err)
		}
		approved, err := source.flows.Decide(ctx, source.scope, wf.ID, wf.Version, "exit-approve", "approve", workflow.Decision{Hash: wf.Hash, Revision: wf.Revision})
		if err != nil {
			t.Fatal(err)
		}
		if err = json.Unmarshal(approved.Resource, &wf); err != nil {
			t.Fatal(err)
		}
		started, err := source.flows.Run(ctx, source.scope, "exit-run", workflow.RunRequest{Workflow: workflow.Reference{ID: wf.ID, Version: wf.Version, Hash: wf.Hash}, FileID: file.ID})
		if err != nil {
			t.Fatal(err)
		}
		if err = json.Unmarshal(started.Resource, &sourceRun); err != nil {
			t.Fatal(err)
		}
		if worked, err := source.flows.Work(ctx, source.scope, sourceRun.ID, "exit-work"); err != nil || worked.Status == nil || worked.Status.Run.State != "succeeded" {
			t.Fatal("the source workflow run", err)
		}
		// An active schedule that sends the folder's CSV files once, half a
		// minute from now: a schedule takes the files that are there by its
		// time, and moving them to the destination takes a busy machine more
		// than a few seconds. The source never ticks it. Activation takes the
		// next time from the calendar's start, and missed occurrences are
		// caught up within the ten-minute deadline, so however long the exit
		// takes, the destination runs that occurrence when it ticks.
		identity, err := source.db.Identity(ctx, source.scope)
		if err != nil {
			t.Fatal(err)
		}
		scheduleDue = time.Now().UTC().Truncate(time.Second).Add(30 * time.Second)
		selection := workflow.ScheduleSelection{Name: "Nightly settlement", Workflow: workflow.Reference{ID: wf.ID, Version: wf.Version, Hash: wf.Hash},
			Source: workflow.ScheduleSourceSelection{Directory: "/payroll", Pattern: "*.csv"},
			Calendar: calendar.Selection{Zone: "UTC", Start: scheduleDue, End: scheduleDue.Add(time.Minute), Times: []string{scheduleDue.Format("15:04:05")},
				Weekdays: []int{0, 1, 2, 3, 4, 5, 6}, Holidays: []string{}, Gap: "skip", Fold: "both"},
			Missed: "all", CatchUp: 4, MaxActive: 4, MaxFiles: 2, Deadline: 600, Grace: 1, ExpectedAuthority: identity.AuthorityRevision}
		preview, err := source.flows.PreviewSchedule(ctx, source.scope, selection)
		if err != nil {
			t.Fatal(err)
		}
		drafted, err = source.flows.DraftSchedule(ctx, source.scope, "exit-schedule", workflow.ScheduleDraftRequest{Selection: selection, Hash: preview.Hash})
		var schedule workflow.ScheduleResource
		if err != nil || json.Unmarshal(drafted.Resource, &schedule) != nil {
			t.Fatal("the source schedule draft", err)
		}
		activated, err := source.flows.ControlSchedule(ctx, source.scope, schedule.Schedule.ID, schedule.Schedule.Version, "activate", "exit-schedule-activate",
			workflow.Decision{Hash: schedule.Schedule.Hash, Revision: schedule.Schedule.Revision})
		if err != nil || json.Unmarshal(activated.Resource, &schedule) != nil || schedule.Schedule.State != "active" {
			t.Fatal("the source schedule activation", err)
		}
		deliveries := &delivery.Service{Custody: source.custody}
		direct, err := deliveries.Create(ctx, source.scope, "exit-direct", delivery.Request{FileID: file.ID, Address: receiver.address, User: receiver.user, Directory: receiver.inbox,
			Filename: "direct.csv", HostPublicFile: receiver.hostPublic, KeyFile: sourceKey, KeyPublicFile: sourceKeyPub})
		if err != nil {
			t.Fatal(err)
		}
		if _, err = deliveries.Command(ctx, source.scope, direct.Delivery.ID, "exit-direct-approve", "approve", direct.Delivery.DefinitionHash, direct.Delivery.Revision); err != nil {
			t.Fatal(err)
		}
		if done, err := deliveries.Work(ctx, source.scope, direct.Delivery.ID); err != nil || done.State != "succeeded" {
			t.Fatal("the source direct delivery", err)
		}
	})
	arrived := func() map[string][]byte {
		t.Helper()
		entries, err := os.ReadDir(receiver.inbox)
		if err != nil {
			t.Fatal(err)
		}
		got := map[string][]byte{}
		for _, e := range entries {
			data, err := os.ReadFile(filepath.Join(receiver.inbox, e.Name()))
			if err != nil {
				t.Fatal(err)
			}
			got[e.Name()] = data
		}
		return got
	}
	if got := arrived(); len(got) != 2 {
		t.Fatalf("the stock receiver holds %d files after the source's work, want 2", len(got))
	}

	// The exit, with the ordinary commands, each checked with stock tools.
	estate, receipts, histories := filepath.Join(dir, "estate.tar"), filepath.Join(dir, "receipts.tar"), filepath.Join(dir, "run-histories.tar")
	files, audits := filepath.Join(dir, "files"), filepath.Join(dir, "audit-segments")
	var exported estateExportReceipt
	stockVerified := func(archive string) {
		t.Helper()
		if err := runEstateVerify([]string{"-input", archive}, io.Discard, io.Discard); err != nil {
			t.Fatal("estate-verify", filepath.Base(archive), err)
		}
		raw, err := exec.Command("tar", "-xOf", archive, "manifest.json").Output()
		if err != nil {
			t.Fatal("stock tar", err)
		}
		var manifest portability.EstateManifest
		if err = json.Unmarshal(raw, &manifest); err != nil {
			t.Fatal(err)
		}
		for _, m := range manifest.Members {
			body, err := exec.Command("tar", "-xOf", archive, m.Name).Output()
			if err != nil || secure.Digest(body) != m.SHA256 {
				t.Fatal("a member differs from its manifest under stock tar", m.Name, err)
			}
		}
	}
	step("exit: estate-export, estate-files-export --history, estate-receipts-export, estate-run-histories-export, audit-export-segments", func() {
		var out bytes.Buffer
		if err := runEstateExport(ctx, source.runtimeDSN, source.token, source.scope.Tenant, source.scope.Partner, estate, &out); err != nil {
			t.Fatal("estate-export", err)
		}
		if err := json.Unmarshal(out.Bytes(), &exported); err != nil || exported.Kinds["partner"] != 1 || exported.Kinds["account"] < 2 || exported.Kinds["connection"] != 1 || exported.Kinds["workflow"] != 1 {
			t.Fatalf("estate-export: %s", out.Bytes())
		}
		if err := os.Mkdir(files, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := runEstateFilesExport(append(source.selectors(), "-output-dir", files, "-history"), io.Discard, io.Discard); err != nil {
			t.Fatal("estate-files-export", err)
		}
		out.Reset()
		if err := runEstateReceiptsExport(ctx, source.runtimeDSN, source.token, source.scope.Tenant, source.scope.Partner, receipts, "", "", false, 1000, &out); err != nil {
			t.Fatal("estate-receipts-export", err)
		}
		var r estateReceiptsReceipt
		if json.Unmarshal(out.Bytes(), &r) != nil || r.Members != 2 || r.Next != "" {
			t.Fatalf("estate-receipts-export: %s", out.Bytes())
		}
		out.Reset()
		if err := runEstateRunHistoriesExport(ctx, source.runtimeDSN, source.token, source.scope.Tenant, source.scope.Partner, source.storage, histories, "", 1000, &out); err != nil {
			t.Fatal("estate-run-histories-export", err)
		}
		if json.Unmarshal(out.Bytes(), &r) != nil || r.Members != 1 || r.Next != "" {
			t.Fatalf("estate-run-histories-export: %s", out.Bytes())
		}
		key, public := filepath.Join(dir, "audit.key"), filepath.Join(dir, "audit.pub")
		if err := secure.GenerateAuditIdentity(key, public); err != nil {
			t.Fatal(err)
		}
		out.Reset()
		if err := runAuditExportSegments(ctx, source.runtimeDSN, source.token, source.scope.Tenant, source.scope.Partner, key, audits, 20, 8<<20, &out); err != nil {
			t.Fatal("audit-export-segments", err)
		}
		for _, archive := range []string{estate, receipts, histories} {
			stockVerified(archive)
		}
		raw, err := exec.Command("python3", "-I", "../../scripts/verify-audit-segments.py", "--segments-dir", audits, "--trusted-key", public,
			"--tenant", source.scope.Tenant, "--partner", source.scope.Partner).Output()
		var verified map[string]any
		if err != nil || json.Unmarshal(raw, &verified) != nil || verified["verified"] != true || verified["segments"].(float64) < 2 {
			t.Fatalf("stock OpenSSL refused the audit segments: %v %s", err, raw)
		}
		artifacts["estate_sha256"], artifacts["receipts_sha256"], artifacts["run_histories_sha256"] = exported.SHA256, digestFile(receipts), digestFile(histories)
		artifacts["files_sheet_sha256"] = digestFile(filepath.Join(files, "estate-files.json"))
		artifacts["audit_export"] = map[string]any{"segments": verified["segments"], "event_count": verified["event_count"], "openssl": verified["openssl"]}
	})

	// The destination's own decisions, then the restore.
	raw, err := exec.Command("tar", "-xOf", estate, "manifest.json").Output()
	if err != nil {
		t.Fatal(err)
	}
	var manifest portability.EstateManifest
	if err = json.Unmarshal(raw, &manifest); err != nil {
		t.Fatal(err)
	}
	newPartner, newPartnerAdmin, newAlice, newBob, newEndpoint := secure.NewID(), secure.NewID(), secure.NewID(), secure.NewID(), secure.NewID()
	newPartnerToken, newAliceToken, newBobToken := filepath.Join(dir, "new-payroll-admin.token"), filepath.Join(dir, "new-alice.token"), filepath.Join(dir, "new-bob.token")
	for _, token := range []string{newPartnerToken, newAliceToken, newBobToken} {
		if err = secure.WriteToken(token); err != nil {
			t.Fatal(err)
		}
	}
	page, err := destination.db.Partners(ctx, destination.scope, "", 100)
	if err != nil {
		t.Fatal(err)
	}
	members := map[string]map[string]json.RawMessage{}
	for _, m := range manifest.Members {
		switch m.Kind {
		case "partner":
			members[m.Name] = map[string]json.RawMessage{"partner_id": value(newPartner), "admin_id": value(newPartnerAdmin), "--new-token-file": value(newPartnerToken),
				"permissions": value([]string{"accounts_manage", "admin", "list", "read"}), "expected_authority_revision": value(page.Authority), "expected_tenant_revision": value(page.TenantRevision)}
		case "account":
			var ref custody.AccountExportReference
			if json.Unmarshal(m.Source, &ref) == nil && ref.ID == aliceID {
				members[m.Name] = map[string]json.RawMessage{"account_id": value(newAlice), "policy.namespace_root": value("/"), "policy.permissions": value([]string{"list", "read", "write"}),
					"--new-token-file": value(newAliceToken)}
			}
			if ref.ID == bobID {
				members[m.Name] = map[string]json.RawMessage{"account_id": value(newBob), "policy.namespace_root": value("/"), "policy.permissions": value([]string{"deliver", "list", "read", "write"}),
					"--new-token-file": value(newBobToken)}
			}
		case "exchange_endpoint":
			members[m.Name] = map[string]json.RawMessage{"endpoint_id": value(newEndpoint)}
		case "retention_policy":
			// The destination has never set one, so its current revision is 0.
			members[m.Name] = map[string]json.RawMessage{"expected_revision": value(0)}
		case "partner_storage_limit":
			// Nor has a partner that is only just made.
			members[m.Name] = map[string]json.RawMessage{"expected_revision": value(0)}
		case "connection":
			members[m.Name] = map[string]json.RawMessage{"host_public_file": value(receiver.hostPublic), "key_file": value(destinationKey), "key_public_file": value(destinationKeyPub)}
		}
	}
	bindings := filepath.Join(dir, "bindings.json")
	if err = os.WriteFile(bindings, value(estateBindings{Schema: 1, Estate: exported.SHA256, Members: members, References: map[string]workflow.Reference{}}), 0o600); err != nil {
		t.Fatal(err)
	}
	report := filepath.Join(dir, "estate-restore-report.json")
	var restored estateRestoreReport
	var restoredWorkflow workflow.Reference
	step("restore into the clean destination: estate-restore, estate-files-restore --accounts, receipts and histories kept", func() {
		var out bytes.Buffer
		if err := runEstateRestore(append(destination.selectors(), "-input", estate, "-bindings-file", bindings), &out); err != nil {
			t.Fatalf("estate-restore: %v %s", err, out.Bytes())
		}
		if err := os.WriteFile(report, out.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(out.Bytes(), &restored); err != nil {
			t.Fatal(err)
		}
		for _, m := range restored.Members {
			if m.Kind == "workflow" && m.Outcome == "restored" && m.Destination != nil {
				restoredWorkflow = *m.Destination
			}
		}
		if restored.Counts["refused"] != 0 || restoredWorkflow.ID == "" {
			t.Fatalf("estate-restore did not restore the workflow: %s", out.Bytes())
		}
		// The schedule waits for its workflow's approval in the destination.
		waiting := 0
		for _, m := range restored.Members {
			if m.Kind == "schedule" {
				if m.Outcome != "waiting" || !strings.Contains(m.Detail, "approve workflow "+restoredWorkflow.ID) {
					t.Fatalf("the schedule before its workflow's approval: %+v", m)
				}
				waiting++
			}
		}
		if waiting != 1 {
			t.Fatalf("the estate carried %d schedules, want 1: %s", waiting, out.Bytes())
		}
		var keep bytes.Buffer
		for _, archive := range []string{receipts, histories} {
			sha := digestFile(archive)
			kept := filepath.Join(dir, "kept-"+sha[:8]+".json")
			if err := os.WriteFile(kept, value(estateBindings{Schema: 1, Estate: sha, Members: map[string]map[string]json.RawMessage{}, References: map[string]workflow.Reference{}}), 0o600); err != nil {
				t.Fatal(err)
			}
			keep.Reset()
			if err := runEstateRestore(append(destination.selectors(), "-input", archive, "-bindings-file", kept), &keep); err != nil {
				t.Fatalf("estate-restore of %s: %v %s", filepath.Base(archive), err, keep.Bytes())
			}
			var r estateRestoreReport
			if json.Unmarshal(keep.Bytes(), &r) != nil || r.Counts["kept"] < 1 || len(r.Counts) != 1 {
				t.Fatalf("%s was not kept as evidence: %s", filepath.Base(archive), keep.Bytes())
			}
		}
		if err := runEstateFilesRestore(append(destination.selectors(), "-input-dir", files, "-accounts", report), io.Discard, io.Discard); err != nil {
			t.Fatal("estate-files-restore", err)
		}
	})
	newAliceScope := store.Scope{Tenant: destination.scope.Tenant, Partner: destination.scope.Partner, TokenHash: hashOf(newAliceToken)}
	// The restored settlement file carries the source's legal hold.
	if entry, err := destination.custody.StatPath(ctx, destination.scope, "/payroll/settlement.csv"); err != nil {
		t.Fatal(err)
	} else if view, err := destination.db.FileRetention(ctx, destination.scope, entry.FileID); err != nil || len(view.Holds) != 1 || view.Holds[0].CaseReference != exitHoldCase ||
		view.Holds[0].ReleasedAt != nil {
		t.Fatalf("the restored settlement file's legal holds %+v %v", view, err)
	}
	if policy, err := destination.db.RetentionPolicy(ctx, destination.scope); err != nil || policy == nil || policy.Revision != 1 || policy.MinimumSeconds != retentionMinimum ||
		policy.ExpireAfterSeconds == nil || *policy.ExpireAfterSeconds != retentionExpiry {
		t.Fatalf("the destination's retention policy %+v %v", policy, err)
	}
	if _, entries, _, err := destination.db.PartnerStorageLimits(ctx, destination.scope, "", 100); err != nil || !slices.ContainsFunc(entries, func(e store.PartnerStorageEntry) bool {
		return e.ID == newPartner && e.Limit != nil && e.Limit.MaxBytes != nil && *e.Limit.MaxBytes == payrollMost
	}) {
		t.Fatalf("the restored partner's storage limit %+v %v", entries, err)
	}
	step("the restored exchange endpoint lets the restored sender offer an artifact to the restored recipient", func() {
		var outcome *estateRestoreOutcome
		for i, m := range restored.Members {
			if m.Kind == "exchange_endpoint" {
				outcome = &restored.Members[i]
			}
		}
		if outcome == nil || outcome.Outcome != "restored" || outcome.EndpointID != newEndpoint || len(outcome.MembersLeftOut) != 0 {
			t.Fatalf("the exchange endpoint's restore: %+v", outcome)
		}
		endpoint, err := destination.db.ExchangeEndpoint(ctx, destination.scope, newEndpoint)
		var definition store.ExchangeEndpointDefinition
		if err != nil || json.Unmarshal(endpoint.Definition, &definition) != nil || definition.Recipient != participant(destination, newAlice) ||
			len(definition.Senders) != 1 || definition.Senders[0] != participant(destination, newBob) {
			t.Fatalf("the restored endpoint %+v %v", endpoint, err)
		}
		bob := store.Scope{Tenant: destination.scope.Tenant, Partner: destination.scope.Partner, TokenHash: hashOf(newBobToken)}
		data := []byte("an artifact bob offers alice after the exit\n")
		file, _, err := destination.custody.Accept(ctx, bob, "exit-exchange-artifact", int64(len(data)), secure.Digest(data), bytes.NewReader(data))
		if err != nil {
			t.Fatal(err)
		}
		offered, err := destination.custody.OfferExchange(ctx, bob, "exit-exchange-offer", store.ExchangeRequest{Schema: 1,
			Artifact:  store.ExchangeArtifact{ID: file.ID, Size: file.Size, SHA256: file.SHA256, Policy: file.Policy},
			Endpoint:  store.ExchangeEndpointReference{ID: endpoint.ID, Revision: endpoint.Revision, Hash: endpoint.Hash},
			ExpiresAt: time.Now().UTC().Add(2 * time.Minute).Truncate(time.Microsecond), Receipt: "availability-only-v1"})
		if err != nil {
			t.Fatal("the restored sender's offer", err)
		}
		limits, _, err := destination.custody.ExchangeLimits()
		if err != nil {
			t.Fatal(err)
		}
		incoming, err := destination.db.IncomingExchanges(ctx, newAliceScope, newEndpoint, "", 10, limits)
		if err != nil || len(incoming.Exchanges) != 1 || incoming.Exchanges[0].ID != offered.Exchange.ID || incoming.Exchanges[0].State != "offered" {
			t.Fatalf("the restored recipient's incoming views: %+v %v", incoming, err)
		}
	})
	if notes, err := destination.custody.StatPath(ctx, destination.scope, "/payroll/alice-notes.txt"); err != nil || notes.Owner != newAlice || notes.Mode != 0o600 {
		t.Fatalf("alice's notes in the destination: %+v %v", notes, err)
	}
	if _, opened, err := destination.custody.DownloadPath(ctx, newAliceScope, "/payroll/alice-notes.txt"); err != nil {
		t.Fatal("alice's new account cannot read her own notes", err)
	} else {
		opened.Close()
	}
	if partners, err := destination.db.Partners(ctx, destination.scope, "", 100); err != nil || !slices.ContainsFunc(partners.Partners, func(p store.Partner) bool {
		return p.ID == newPartner && p.Label == payrollPartner.Label
	}) {
		t.Fatal("the payroll partner was not registered in the destination", err)
	}
	step("the restored workflow, approved in the destination, sends the restored file to the same stock receiver", func() {
		current, err := destination.flows.Configuration(ctx, destination.scope, restoredWorkflow.ID, restoredWorkflow.Version)
		if err != nil {
			t.Fatal(err)
		}
		approved, err := destination.flows.Decide(ctx, destination.scope, current.ID, current.Version, "exit-destination-approve", "approve", workflow.Decision{Hash: current.Hash, Revision: current.Revision})
		if err != nil {
			t.Fatal(err)
		}
		var wfDestination store.Configuration
		if err = json.Unmarshal(approved.Resource, &wfDestination); err != nil {
			t.Fatal(err)
		}
		entry, err := destination.custody.StatPath(ctx, destination.scope, "/payroll/settlement.csv")
		if err != nil {
			t.Fatal(err)
		}
		started, err := destination.flows.Run(ctx, destination.scope, "exit-destination-run", workflow.RunRequest{Workflow: workflow.Reference{ID: wfDestination.ID, Version: wfDestination.Version, Hash: wfDestination.Hash}, FileID: entry.FileID})
		if err != nil {
			t.Fatal(err)
		}
		var run store.WorkflowRun
		if err = json.Unmarshal(started.Resource, &run); err != nil {
			t.Fatal(err)
		}
		if worked, err := destination.flows.Work(ctx, destination.scope, run.ID, "exit-destination-work"); err != nil || worked.Status == nil || worked.Status.Run.State != "succeeded" {
			t.Fatal("the destination's workflow run", err)
		}
	})
	step("the restored schedule, restored again after its workflow's approval and activated, runs at its time", func() {
		var out bytes.Buffer
		if err := runEstateRestore(append(destination.selectors(), "-input", estate, "-bindings-file", bindings), &out); err != nil {
			t.Fatalf("estate-restore after the workflow's approval: %v %s", err, out.Bytes())
		}
		var again estateRestoreReport
		if err := json.Unmarshal(out.Bytes(), &again); err != nil || again.Counts["refused"] != 0 || again.Counts["waiting"] != 0 {
			t.Fatalf("estate-restore after the workflow's approval: %v %s", err, out.Bytes())
		}
		var restoredSchedule workflow.Reference
		for _, m := range again.Members {
			if m.Kind == "schedule" && m.Outcome == "restored" && m.Destination != nil {
				restoredSchedule = *m.Destination
			}
		}
		view, err := destination.flows.ScheduleStatus(ctx, destination.scope, restoredSchedule.ID, restoredSchedule.Version)
		if err != nil || view.Schedule == nil || view.Schedule.State != "draft" {
			t.Fatal("the restored schedule", restoredSchedule, err)
		}
		// Activated only after its time has passed on PostgreSQL's clock, as on
		// a slow exit: the occurrence still runs.
		for deadline := time.Now().Add(90 * time.Second); ; time.Sleep(100 * time.Millisecond) {
			var passed bool
			if err := destination.db.Pool.QueryRow(ctx, `SELECT clock_timestamp()>=$1`, scheduleDue.Add(time.Second)).Scan(&passed); err != nil {
				t.Fatal(err)
			}
			if passed {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("the schedule's time never passed on PostgreSQL's clock")
			}
		}
		activated, err := destination.flows.ControlSchedule(ctx, destination.scope, restoredSchedule.ID, restoredSchedule.Version, "activate", "exit-destination-schedule-activate",
			workflow.Decision{Hash: view.Schedule.Hash, Revision: view.Schedule.Revision})
		var active workflow.ScheduleResource
		if err != nil || json.Unmarshal(activated.Resource, &active) != nil || active.Schedule.State != "active" {
			t.Fatal("the destination's schedule activation", err)
		}
		ticked, err := destination.flows.TickSchedule(ctx, destination.scope, restoredSchedule.ID, restoredSchedule.Version, "exit-destination-tick", workflow.ScheduleTickRequest{Limit: 1})
		var tick workflow.ScheduleTickResult
		if err != nil || json.Unmarshal(ticked.Resource, &tick) != nil || len(tick.RunIDs) != 1 {
			t.Fatalf("the destination's schedule tick: %v %+v", err, tick)
		}
		if worked, err := destination.flows.Work(ctx, destination.scope, tick.RunIDs[0], "exit-destination-scheduled-work"); err != nil || worked.Status == nil || worked.Status.Run.State != "succeeded" {
			t.Fatal("the destination's scheduled run", err)
		}
	})
	got := arrived()
	if len(got) != 4 {
		t.Fatalf("the stock receiver holds %d files, want 4", len(got))
	}
	for name, data := range got {
		if !bytes.Equal(data, settlement) {
			t.Fatalf("%s differs from the source's settlement file", name)
		}
	}
	keys := receiver.acceptedKeys(t)
	if destinationFingerprint := fingerprint(t, ctx, destinationKeyPub); len(keys) != 4 || keys[2] != destinationFingerprint || keys[3] != destinationFingerprint {
		t.Fatalf("the destination's sessions did not use its own key: %v", keys)
	}

	record := map[string]any{"journey": "J12", "kind": "assisted local journey (automated); not independent adoption", "observed_at": time.Now().UTC().Format(time.RFC3339),
		"environment": map[string]any{"go": runtime.Version(), "os": runtime.GOOS + "/" + runtime.GOARCH, "receiver": "task-owned stock OpenSSH sshd on loopback"},
		"steps":       steps, "artifacts": artifacts, "duration_seconds": time.Since(began).Seconds(), "outcome": "passed"}
	data, err := json.MarshalIndent(record, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if path := os.Getenv("FREIGHTCTL_JOURNEY_RECORD"); path != "" {
		if err = os.WriteFile(path, append(data, '\n'), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	t.Logf("journey 12 record:\n%s", data)
}

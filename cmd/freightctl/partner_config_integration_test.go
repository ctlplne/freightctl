//go:build integration

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/partnerconfig"
	"github.com/ctlplne/freightctl/internal/store"
)

// TestPartnerConfigCLIPlansAndAppliesExactlyTheReviewedChanges runs
// config-plan and config-apply against PostgreSQL: a reader cannot plan, an
// unreviewed digest changes nothing, the reviewed plan creates the folders,
// template, retention policy, unused-accounts rule and branding once and leaves nothing pending,
// a stale review is refused after someone changes a folder by hand, the
// new plan repairs exactly that folder, and retiring a template is a
// written, reviewed change.
func TestPartnerConfigCLIPlansAndAppliesExactlyTheReviewedChanges(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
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
	svc := &custody.Service{DB: db, NamespaceMaxEntries: 1000}
	readerID, groupID := secure.NewID(), secure.NewID()
	if _, err = db.ChangeAccount(ctx, scope, "config-reader", store.AccountCommand{Operation: "create", ID: readerID, CredentialHash: digest(readerToken),
		Policy: &store.AccountPolicy{Label: "reader", Root: "/", Permissions: []string{"read", "list"}}}); err != nil {
		t.Fatal(err)
	}
	templateID := secure.NewID()
	config := func(name string, retired bool) string {
		template := `{"id":"` + templateID + `","label":"Supplier","namespace_root":"/partners","home_folders":true,"permissions":["write","read","list"],"lifetime_days":30}`
		if retired {
			template = `{"id":"` + templateID + `","retired":true}`
		}
		p := filepath.Join(dir, name)
		body := `{"schema":"freightctl-partner-config/v1",
 "account_groups":[{"id":"` + groupID + `","label":"Contractors","members":["` + readerID + `"],"account_inactivity":{"inactive_days":30}}],
 "folders":[{"path":"/partners/eu","mode":"0770"},{"path":"/partners","mode":"0750"}],
 "account_templates":[` + template + `],
 "retention":{"minimum_seconds":86400,"expire_after_seconds":2592000},
 "account_inactivity":{"inactive_days":120},
 "branding":{"display_name":"Acme Logistics","accent":"#176249","message":"Upload manifests here."}}`
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	file := config("partner.json", false)
	run := func(token, command, request, reviewed string) (map[string]any, error) {
		t.Helper()
		args := []string{"-tenant", scope.Tenant, "-partner", scope.Partner, "-dsn-file", runtimeRef, "-token-file", token, "-request-file", request}
		if reviewed != "" {
			args = append(args, "-plan-sha256", reviewed)
		}
		var stdout bytes.Buffer
		err := runPartnerConfig(command, args, &stdout, &bytes.Buffer{})
		var out map[string]any
		json.Unmarshal(stdout.Bytes(), &out)
		return out, err
	}
	if _, err = run(readerToken, "config-plan", file, ""); !errors.Is(err, store.ErrForbidden) {
		t.Fatal("a reader planned", err)
	}
	plan, err := run(adminToken, "config-plan", file, "")
	if err != nil || plan["pending"] != float64(8) || len(plan["changes"].([]any)) != 8 {
		t.Fatal("plan", err, plan)
	}
	reviewed := plan["plan_sha256"].(string)
	if _, err = run(adminToken, "config-apply", file, strings.Repeat("0", 64)); !errors.Is(err, partnerconfig.ErrPlanChanged) {
		t.Fatal("an unreviewed digest", err)
	}
	if _, err = svc.StatPath(ctx, scope, "/partners"); !errors.Is(err, store.ErrNotFound) {
		t.Fatal("an unreviewed digest changed the partner", err)
	}
	applied, err := run(adminToken, "config-apply", file, reviewed)
	if err != nil || applied["pending_after"] != float64(0) || len(applied["report"].(map[string]any)["outcomes"].([]any)) != 8 {
		t.Fatal("apply", err, applied)
	}
	for path, mode := range map[string]uint32{"/partners": 0o750, "/partners/eu": 0o770} {
		if e, err := svc.StatPath(ctx, scope, path); err != nil || e.Kind != "dir" || e.Mode != mode {
			t.Fatal(path, err, e)
		}
	}
	templates, err := db.AccountTemplates(ctx, scope)
	if err != nil || len(templates) != 1 || templates[0].ID != templateID || templates[0].Revision != 1 || strings.Join(templates[0].Permissions, ",") != "list,read,write" {
		t.Fatal("template", err, templates)
	}
	policy, err := db.RetentionPolicy(ctx, scope)
	if err != nil || policy == nil || policy.MinimumSeconds != 86400 || policy.ExpireAfterSeconds == nil || *policy.ExpireAfterSeconds != 2592000 {
		t.Fatal("retention", err, policy)
	}
	if b, err := db.Branding(ctx, scope); err != nil || b.DisplayName != "Acme Logistics" || b.Accent != "#176249" {
		t.Fatal("branding", err, b)
	}
	if rule, _, err := db.AccountInactivity(ctx, scope, 0); err != nil || rule.InactiveDays == nil || *rule.InactiveDays != 120 || rule.Revision != 1 {
		t.Fatal("unused-accounts rule", err, rule)
	}
	// The group the file made, then its own, stricter rule.
	if rule, _, err := db.AccountGroupInactivity(ctx, scope, groupID, 0); err != nil || rule.InactiveDays == nil || *rule.InactiveDays != 30 || rule.Revision != 1 {
		t.Fatal("the group's unused-accounts rule", err, rule)
	}
	if _, err = run(adminToken, "config-apply", file, reviewed); !errors.Is(err, partnerconfig.ErrPlanChanged) {
		t.Fatal("the same review applied twice", err)
	}

	// Someone tightens a folder by hand: the old review is stale and the new
	// plan names exactly that folder at its new revision.
	eu, _ := svc.StatPath(ctx, scope, "/partners/eu")
	tight, rev := uint32(0o700), eu.Revision
	if _, err = svc.PathCommand(ctx, scope, "config-test-by-hand", store.PathCommand{Operation: "setstat", Path: "/partners/eu", Mode: &tight, ExpectedRevision: &rev}); err != nil {
		t.Fatal(err)
	}
	if _, err = run(adminToken, "config-apply", file, applied["plan_sha256_after"].(string)); !errors.Is(err, partnerconfig.ErrPlanChanged) {
		t.Fatal("a stale review after a change by hand", err)
	}
	drift, err := run(adminToken, "config-plan", file, "")
	if err != nil || drift["pending"] != float64(1) {
		t.Fatal("drift plan", err, drift)
	}
	if _, err = run(adminToken, "config-apply", file, drift["plan_sha256"].(string)); err != nil {
		t.Fatal("drift apply", err)
	}
	if e, err := svc.StatPath(ctx, scope, "/partners/eu"); err != nil || e.Mode != 0o770 || e.Revision != rev+2 {
		t.Fatal("the folder was not repaired at its own revision", err, e)
	}
	retire := config("retire.json", true)
	plan, err = run(adminToken, "config-plan", retire, "")
	if err != nil || plan["pending"] != float64(1) {
		t.Fatal("retire plan", err, plan)
	}
	if _, err = run(adminToken, "config-apply", retire, plan["plan_sha256"].(string)); err != nil {
		t.Fatal("retire apply", err)
	}
	if templates, err = db.AccountTemplates(ctx, scope); err != nil || templates[0].State != "retired" {
		t.Fatal("retired", err, templates)
	}
	if _, err = run(adminToken, "config-plan", file, ""); !errors.Is(err, partnerconfig.ErrConfig) {
		t.Fatal("a configuration reviving a retired template", err)
	}
}

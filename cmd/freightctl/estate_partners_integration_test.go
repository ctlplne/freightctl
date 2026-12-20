//go:build integration

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/portability"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/ctlplne/freightctl/internal/workflow"
)

// TestEstateCarriesTheTenantsPartnerMappings moves a tenant's partner
// directory with the ordinary exit commands. A tenant directory
// administrator's estate-export carries every other registered partner as
// the same file partner-export writes, names the partner made by deployment
// maintenance (which has no registration to carry) under skipped, and
// leaves out the exporting partner itself; an account without directory
// authority sees the kind skipped as forbidden. In another tenant,
// estate-restore registers the bound partner through the ordinary partner
// registration with the source's labels and the destination's narrower
// permissions. A binding wider than the source is refused before anything
// is made, a stale reviewed revision is refused, a rerun replays, and an
// administrator without directory authority cannot restore a partner. The
// new partner's administrator signs in with the new token only, inside the
// new partner, and gains no directory authority.
func TestEstateCarriesTheTenantsPartnerMappings(t *testing.T) {
	ctx := context.Background()
	adminRef, runtimeRef := os.Getenv("FREIGHTCTL_TEST_ADMIN_FILE"), os.Getenv("FREIGHTCTL_TEST_RUNTIME_FILE")
	if adminRef == "" || runtimeRef == "" {
		t.Fatal("real PostgreSQL references are required")
	}
	dir := privateCLIDirectory(t)
	storage := filepath.Join(t.TempDir(), "custody")
	disk, err := custody.Open(storage)
	if err != nil {
		t.Fatal(err)
	}
	defer disk.Close()
	hashOf := func(token string) string {
		t.Helper()
		s, err := secure.ReadSecret(token, 64)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		return secure.Digest(s.Bytes)
	}
	newToken := func(name string) string {
		t.Helper()
		token := filepath.Join(dir, name+".token")
		if err := secure.WriteToken(token); err != nil {
			t.Fatal(err)
		}
		return token
	}
	db, err := store.Open(ctx, runtimeRef)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Pool.Close()
	// directory makes a tenant whose control partner's first administrator
	// holds tenant directory authority, as an opted-in first run grants it.
	directory := func(name string) (store.Scope, string) {
		t.Helper()
		scope := store.Scope{Tenant: secure.NewID(), Partner: secure.NewID()}
		token := newToken(name)
		if err := store.Provision(ctx, adminRef, scope.Tenant, scope.Partner, token); err != nil {
			t.Fatal(err)
		}
		scope.TokenHash = hashOf(token)
		who, err := db.Identity(ctx, scope)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = store.AdministerTenant(ctx, adminRef, scope.Tenant, scope.Partner, "estate-partners-grant",
			store.TenantAdminCommand{Operation: "grant", Actor: who.Actor, ExpectedAuthority: who.AuthorityRevision}); err != nil {
			t.Fatal(err)
		}
		return scope, token
	}
	revisions := func(scope store.Scope) (int64, int64) {
		t.Helper()
		page, err := db.Partners(ctx, scope, "", 100)
		if err != nil {
			t.Fatal(err)
		}
		return page.Authority, page.TenantRevision
	}
	account := func(scope store.Scope, label string, permissions ...string) string {
		t.Helper()
		token := newToken(label)
		if _, err := db.ChangeAccount(ctx, scope, "estate-partners-"+label, store.AccountCommand{Operation: "create", ID: secure.NewID(), CredentialHash: hashOf(token),
			Policy: &store.AccountPolicy{Label: label, Root: "/", Permissions: permissions}}); err != nil {
			t.Fatal(label, err)
		}
		return token
	}

	source, sourceToken := directory("partners-source")
	authority, tenantRevision := revisions(source)
	register := func(label string, permissions []string) *store.Partner {
		t.Helper()
		result, err := db.RegisterPartner(ctx, source, "estate-partners-"+strings.ReplaceAll(strings.ToLower(label), " ", "-"), store.PartnerCommand{
			Partner: secure.NewID(), Admin: secure.NewID(), Label: label, AdminLabel: label + " administrator",
			Credential: hashOf(newToken(label)), Permissions: permissions, ExpectedAuthority: authority, ExpectedTenant: tenantRevision})
		if err != nil {
			t.Fatal(label, err)
		}
		return &result.Partner
	}
	payroll := register("Payroll partner", slices.Clone(store.DefaultPermissions))
	claimsPermissions := []string{"read", "write", "list", "admin", "accounts_manage"}
	claims := register("Claims partner", claimsPermissions)
	// A partner made by deployment maintenance has no registration record.
	maintained := secure.NewID()
	if err = store.Provision(ctx, adminRef, source.Tenant, maintained, newToken("maintained")); err != nil {
		t.Fatal(err)
	}

	// An account without directory authority sees the kind skipped.
	clerkToken := account(source, "clerk", "list", "read")
	var buf bytes.Buffer
	if err = runEstateExport(ctx, runtimeRef, clerkToken, source.Tenant, source.Partner, filepath.Join(dir, "clerk-estate.tar"), &buf); err != nil {
		t.Fatal("estate-export without directory authority", err)
	}
	var clerk estateExportReceipt
	if err = json.Unmarshal(buf.Bytes(), &clerk); err != nil {
		t.Fatal(err)
	}
	if clerk.Kinds["partner"] != 0 || !slices.Contains(clerk.Skipped, portability.EstateSkip{Kind: "partner", Reason: "forbidden"}) {
		t.Fatalf("an account without directory authority: %s", buf.Bytes())
	}

	archive := filepath.Join(dir, "estate.tar")
	buf.Reset()
	if err = runEstateExport(ctx, runtimeRef, sourceToken, source.Tenant, source.Partner, archive, &buf); err != nil {
		t.Fatal("estate-export", err)
	}
	var exported estateExportReceipt
	if err = json.Unmarshal(buf.Bytes(), &exported); err != nil {
		t.Fatal(err)
	}
	if exported.Kinds["partner"] != 2 || !slices.Equal(exported.Skipped, []portability.EstateSkip{{Kind: "partner", Reason: "no_registration", ID: maintained}}) {
		t.Fatalf("the directory administrator's estate: %s", buf.Bytes())
	}
	// Stock tar lists the partners first, and each is byte for byte what
	// partner-export writes for that registration.
	listing, err := exec.Command("tar", "-tf", archive).Output()
	if err != nil {
		t.Fatal("stock tar", err)
	}
	names := strings.Fields(string(listing))
	payrollMember, claimsMember := "partners/"+payroll.ID+".json", "partners/"+claims.ID+".json"
	if len(names) < 3 || names[0] != "manifest.json" || !slices.Contains(names[1:3], payrollMember) || !slices.Contains(names[1:3], claimsMember) ||
		slices.Contains(names, "partners/"+source.Partner+".json") || slices.Contains(names, "partners/"+maintained+".json") {
		t.Fatalf("the archive's entries: %s", listing)
	}
	for _, p := range []*store.Partner{payroll, claims} {
		single := filepath.Join(dir, "partner-"+p.ID+".json")
		if err = portableConfigurationExport(ctx, runtimeRef, sourceToken, source.Tenant, source.Partner, single, "partner", workflow.Reference{ID: p.ID},
			portablePartnerExporter(p.Event), &bytes.Buffer{}); err != nil {
			t.Fatal("partner-export", err)
		}
		want, err := os.ReadFile(single)
		if err != nil {
			t.Fatal(err)
		}
		got, err := exec.Command("tar", "-xOf", archive, "partners/"+p.ID+".json").Output()
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("%s differs from partner-export: %v", p.ID, err)
		}
	}

	destination, destinationToken := directory("partners-destination")
	destAuthority, destTenant := revisions(destination)
	selectors := func(scope store.Scope, token string) []string {
		return []string{"-tenant", scope.Tenant, "-partner", scope.Partner, "-token-file", token, "-dsn-file", runtimeRef, "-storage", storage}
	}
	value := func(v any) json.RawMessage {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	writeBindings := func(name string, members map[string]map[string]json.RawMessage) string {
		t.Helper()
		data, err := json.Marshal(estateBindings{Schema: 1, Estate: exported.SHA256, Members: members, References: map[string]workflow.Reference{}})
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, name+".json")
		if err = os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	restore := func(scope store.Scope, token, bindings string) (map[string]estateRestoreOutcome, error) {
		t.Helper()
		var out bytes.Buffer
		args := append(selectors(scope, token), "-input", archive, "-bindings-file", bindings)
		err := runEstateRestore(args, &out)
		var report estateRestoreReport
		if out.Len() == 0 {
			return nil, err
		}
		if json.Unmarshal(out.Bytes(), &report) != nil {
			t.Fatalf("estate-restore report: %v %s", err, out.Bytes())
		}
		got := map[string]estateRestoreOutcome{}
		for _, m := range report.Members {
			got[m.Name] = m
		}
		return got, err
	}
	partners := func() []store.Partner {
		t.Helper()
		page, err := db.Partners(ctx, destination, "", 100)
		if err != nil {
			t.Fatal(err)
		}
		return page.Partners
	}
	before := len(partners())

	newPayroll, newAdmin, newAdminToken := secure.NewID(), secure.NewID(), newToken("new-payroll-admin")
	narrowed := []string{"read", "write", "list", "manage_paths", "admin", "accounts_manage", "workflow_manage"}
	payrollBinding := func(expectedAuthority int64) map[string]json.RawMessage {
		return map[string]json.RawMessage{"partner_id": value(newPayroll), "admin_id": value(newAdmin), "--new-token-file": value(newAdminToken),
			"permissions": value(narrowed), "expected_authority_revision": value(expectedAuthority), "expected_tenant_revision": value(destTenant)}
	}
	// A binding wider than the source registration stops the whole run
	// before anything is made.
	wider := map[string]json.RawMessage{"partner_id": value(secure.NewID()), "admin_id": value(secure.NewID()), "--new-token-file": value(newToken("wider")),
		"permissions": value(append(slices.Clone(claimsPermissions), "workflow_approve")), "expected_authority_revision": value(destAuthority), "expected_tenant_revision": value(destTenant)}
	if _, err = restore(destination, destinationToken, writeBindings("wider", map[string]map[string]json.RawMessage{payrollMember: payrollBinding(destAuthority), claimsMember: wider})); err == nil ||
		!strings.Contains(err.Error(), "wider than the source registration") {
		t.Fatal("a binding wider than the source registration", err)
	}
	if got := len(partners()); got != before {
		t.Fatalf("a refused run made %d partners", got-before)
	}
	// A review of a directory revision that is no longer current is refused
	// as that member's outcome; the unbound partner says what it needs.
	stale := writeBindings("stale", map[string]map[string]json.RawMessage{payrollMember: payrollBinding(destAuthority + 1)})
	got, err := restore(destination, destinationToken, stale)
	if !errors.Is(err, errEstateRestore) || got[payrollMember].Outcome != "refused" || got[claimsMember].Outcome != "unbound" ||
		!strings.Contains(got[claimsMember].Detail, "partner_id, admin_id, --new-token-file, permissions") {
		t.Fatalf("a stale review: %v %+v", err, got)
	}
	reviewed := writeBindings("reviewed", map[string]map[string]json.RawMessage{payrollMember: payrollBinding(destAuthority)})
	got, err = restore(destination, destinationToken, reviewed)
	if err != nil || got[payrollMember].Outcome != "restored" || got[payrollMember].PartnerID != newPayroll || got[payrollMember].AccountID != newAdmin {
		t.Fatalf("estate-restore: %v %+v", err, got)
	}
	var restored *store.Partner
	for _, p := range partners() {
		if p.ID == newPayroll {
			restored = &p
		}
	}
	if restored == nil || restored.Label != payroll.Label || restored.AdminLabel != payroll.AdminLabel || restored.Admin != newAdmin || restored.Event == "" || restored.Event == payroll.Event {
		t.Fatalf("the destination's directory: %+v", restored)
	}
	if want, have := slices.Sorted(slices.Values(narrowed)), slices.Sorted(slices.Values(restored.Permissions)); !slices.Equal(want, have) {
		t.Fatalf("restored permissions %v, want %v", have, want)
	}
	// The new administrator signs in to the new partner with the new token
	// only, with the reviewed permissions and no directory authority.
	newScope := store.Scope{Tenant: destination.Tenant, Partner: newPayroll, TokenHash: hashOf(newAdminToken)}
	who, err := db.Identity(ctx, newScope)
	if err != nil || who.Actor != newAdmin || who.TenantAdministration || !slices.Equal(slices.Sorted(slices.Values(who.Permissions)), slices.Sorted(slices.Values(narrowed))) {
		t.Fatalf("the new administrator: %+v %v", who, err)
	}
	if _, err = db.Partners(ctx, newScope, "", 10); !errors.Is(err, store.ErrForbidden) {
		t.Fatal("the restored administrator read the tenant directory", err)
	}
	for _, token := range []string{sourceToken, destinationToken} {
		if _, err = db.Identity(ctx, store.Scope{Tenant: destination.Tenant, Partner: newPayroll, TokenHash: hashOf(token)}); err == nil {
			t.Fatal("another credential signed in to the restored partner")
		}
	}
	// Running it again replays the registration.
	got, err = restore(destination, destinationToken, reviewed)
	if err != nil || got[payrollMember].Outcome != "replayed" || got[payrollMember].PartnerID != newPayroll {
		t.Fatalf("estate-restore again: %v %+v", err, got)
	}
	// An administrator without directory authority cannot register one.
	manager := account(destination, "manager", store.DefaultPermissions...)
	claimsBinding := map[string]json.RawMessage{"partner_id": value(secure.NewID()), "admin_id": value(secure.NewID()), "--new-token-file": value(newToken("claims-admin")),
		"permissions": value(claimsPermissions), "expected_authority_revision": value(int64(1)), "expected_tenant_revision": value(destTenant)}
	got, err = restore(destination, manager, writeBindings("manager", map[string]map[string]json.RawMessage{claimsMember: claimsBinding}))
	if !errors.Is(err, errEstateRestore) || got[claimsMember].Outcome != "refused" {
		t.Fatalf("a restore without directory authority: %v %+v", err, got)
	}
	if got := len(partners()); got != before+1 {
		t.Fatalf("the destination has %d new partners, want 1", got-before)
	}
}

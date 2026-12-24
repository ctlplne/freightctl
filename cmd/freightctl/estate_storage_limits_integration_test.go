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
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/portability"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/ctlplne/freightctl/internal/workflow"
)

// TestEstateCarriesWhatPartnersMayStore moves partners' storage limits to
// another tenant with the ordinary exit commands. The estate of a tenant
// administrator holds the latest limit of each partner that has one, and an
// account without that authority sees the kind skipped. In the destination
// the exporting partner's limit goes to the partner that runs the restore,
// and a registered partner's to the partner restored in its place, in force
// at once for whoever stores files there. A limit without a binding, one
// whose partner was not restored yet, one for a partner that the archive
// does not carry, and one that would replace a limit nobody reviewed leave
// the destination as it was. Running it again replays it. The rule for every
// partner without a limit moves the same way.
func TestEstateCarriesWhatPartnersMayStore(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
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
	db, err := store.Open(ctx, runtimeRef)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Pool.Close()
	service := &custody.Service{DB: db, Disk: disk, MaxFile: 1 << 20, MaxStored: 64 << 20}
	newToken := func(name string) (path, hash string) {
		t.Helper()
		path = filepath.Join(dir, name+".token")
		if err := secure.WriteToken(path); err != nil {
			t.Fatal(err)
		}
		s, err := secure.ReadSecret(path, 64)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		return path, secure.Digest(s.Bytes)
	}
	directory := func(name string) (store.Scope, string) {
		t.Helper()
		token, hash := newToken(name)
		scope := store.Scope{Tenant: secure.NewID(), Partner: secure.NewID(), TokenHash: hash}
		if err := store.Provision(ctx, adminRef, scope.Tenant, scope.Partner, token); err != nil {
			t.Fatal(err)
		}
		who, err := db.Identity(ctx, scope)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = store.AdministerTenant(ctx, adminRef, scope.Tenant, scope.Partner, "estate-limits-grant",
			store.TenantAdminCommand{Operation: "grant", Actor: who.Actor, ExpectedAuthority: who.AuthorityRevision}); err != nil {
			t.Fatal(err)
		}
		return scope, token
	}
	number := func(n int64) *int64 { return &n }
	setLimit := func(scope store.Scope, key, target string, c store.PartnerStorageCommand) {
		t.Helper()
		if _, err := db.SetPartnerStorageLimit(ctx, scope, key, target, c); err != nil {
			t.Fatal(key, err)
		}
	}
	limits := func(scope store.Scope) map[string]*store.PartnerStorageLimit {
		t.Helper()
		_, entries, _, err := db.PartnerStorageLimits(ctx, scope, "", 100)
		if err != nil {
			t.Fatal(err)
		}
		all := map[string]*store.PartnerStorageLimit{}
		for _, e := range entries {
			if e.Limit != nil {
				all[e.ID] = e.Limit
			}
		}
		return all
	}

	source, sourceToken := directory("limits-source")
	page, err := db.Partners(ctx, source, "", 100)
	if err != nil {
		t.Fatal(err)
	}
	register := func(label string) string {
		t.Helper()
		_, hash := newToken(label)
		result, err := db.RegisterPartner(ctx, source, "estate-limits-"+label, store.PartnerCommand{Partner: secure.NewID(), Admin: secure.NewID(), Label: label,
			AdminLabel: label + " administrator", Credential: hash, Permissions: []string{"accounts_manage", "admin", "list", "read", "write"},
			ExpectedAuthority: page.Authority, ExpectedTenant: page.TenantRevision})
		if err != nil {
			t.Fatal(label, err)
		}
		return result.Partner.ID
	}
	payroll, claims, freed := register("payroll"), register("claims"), register("freed")
	maintained := secure.NewID()
	maintainedToken, _ := newToken("maintained")
	if err = store.Provision(ctx, adminRef, source.Tenant, maintained, maintainedToken); err != nil {
		t.Fatal(err)
	}
	// Payroll's limit was changed once: only the latest one moves. The limit
	// of the freed partner was taken back, so there is none to move.
	setLimit(source, "payroll-1", payroll, store.PartnerStorageCommand{MaxBytes: number(9000)})
	setLimit(source, "payroll-2", payroll, store.PartnerStorageCommand{ExpectedRevision: 1, MaxBytes: number(1000), MaxObjects: number(7)})
	setLimit(source, "claims-1", claims, store.PartnerStorageCommand{MaxObjects: number(5)})
	setLimit(source, "freed-1", freed, store.PartnerStorageCommand{MaxBytes: number(1)})
	setLimit(source, "freed-2", freed, store.PartnerStorageCommand{ExpectedRevision: 1})
	setLimit(source, "maintained-1", maintained, store.PartnerStorageCommand{MaxBytes: number(4000)})
	setLimit(source, "own-1", source.Partner, store.PartnerStorageCommand{MaxBytes: number(2000)})
	setRule := func(scope store.Scope, key string, c store.PartnerStorageCommand) {
		t.Helper()
		if _, err := db.SetPartnerStorageRule(ctx, scope, key, c); err != nil {
			t.Fatal(key, err)
		}
	}
	rule := func(scope store.Scope) *store.PartnerStorageLimit {
		t.Helper()
		rule, _, _, err := db.PartnerStorageLimits(ctx, scope, "", 1)
		if err != nil {
			t.Fatal(err)
		}
		return rule
	}
	setRule(source, "rule-1", store.PartnerStorageCommand{MaxBytes: number(9999)})
	setRule(source, "rule-2", store.PartnerStorageCommand{ExpectedRevision: 1, MaxBytes: number(5000), MaxObjects: number(2)})
	ruleMember := "partner-storage-rules/" + source.Tenant + "-v2.json"
	member := func(id string, revision string) string {
		return "partner-storage-limits/" + id + "-v" + revision + ".json"
	}
	payrollLimit, claimsLimit, maintainedLimit, ownLimit := member(payroll, "2"), member(claims, "1"), member(maintained, "1"), member(source.Partner, "1")

	export := func(token, archive string) estateExportReceipt {
		t.Helper()
		var buf bytes.Buffer
		if err := runEstateExport(ctx, runtimeRef, token, source.Tenant, source.Partner, archive, &buf); err != nil {
			t.Fatal("estate-export", err)
		}
		var receipt estateExportReceipt
		if err := json.Unmarshal(buf.Bytes(), &receipt); err != nil {
			t.Fatal(err)
		}
		return receipt
	}
	clerkToken, clerkHash := newToken("clerk")
	if _, err = db.ChangeAccount(ctx, source, "estate-limits-clerk", store.AccountCommand{Operation: "create", ID: secure.NewID(), CredentialHash: clerkHash,
		Policy: &store.AccountPolicy{Label: "clerk", Root: "/", Permissions: slices.Clone(store.DefaultPermissions)}}); err != nil {
		t.Fatal(err)
	}
	if clerk := export(clerkToken, filepath.Join(dir, "clerk.tar")); clerk.Kinds["partner_storage_limit"] != 0 || clerk.Kinds["partner_storage_rule"] != 0 ||
		!slices.Contains(clerk.Skipped, portability.EstateSkip{Kind: "partner_storage_rule", Reason: "forbidden"}) ||
		!slices.Contains(clerk.Skipped, portability.EstateSkip{Kind: "partner_storage_limit", Reason: "forbidden"}) {
		t.Fatalf("the estate of an account that is no tenant administrator: %+v", clerk)
	}
	// Asked for by itself, a limit is as closed to that account, and only the
	// one in force can be had.
	clerk := store.Scope{Tenant: source.Tenant, Partner: source.Partner, TokenHash: clerkHash}
	for _, c := range []struct {
		scope    store.Scope
		partner  string
		revision int64
		want     error
	}{{clerk, payroll, 2, store.ErrForbidden}, {source, payroll, 1, store.ErrRevision}, {source, secure.NewID(), 1, store.ErrNotFound}, {source, payroll, 0, store.ErrPartnerStorageInput},
		{clerk, "", 2, store.ErrForbidden}, {source, "", 1, store.ErrRevision}} {
		var out bytes.Buffer
		if _, err := service.PreparePortablePartnerStorageLimit(ctx, c.scope, custody.PartnerStorageLimitExportReference{Partner: c.partner, Revision: c.revision}, &out); !errors.Is(err, c.want) || out.Len() != 0 {
			t.Fatalf("revision %d of a limit: %v, want %v; %d bytes", c.revision, err, c.want, out.Len())
		}
	}
	archive := filepath.Join(dir, "estate.tar")
	exported := export(sourceToken, archive)
	if exported.Kinds["partner_storage_limit"] != 4 || exported.Kinds["partner_storage_rule"] != 1 {
		t.Fatalf("the estate holds %v", exported.Kinds)
	}
	listing, err := exec.Command("tar", "-tf", archive).Output()
	if err != nil {
		t.Fatal("stock tar", err)
	}
	for _, name := range []string{payrollLimit, claimsLimit, maintainedLimit, ownLimit, ruleMember} {
		if !slices.Contains(strings.Fields(string(listing)), name) {
			t.Fatalf("no %s among\n%s", name, listing)
		}
	}
	body, err := exec.Command("tar", "-xOf", archive, payrollLimit).Output()
	var document custody.PortablePartnerStorageLimit
	if err != nil || json.Unmarshal(body, &document) != nil || *document.Registration.MaxBytes != 1000 || *document.Registration.MaxObjects != 7 ||
		document.Registration.ExpectedRevision != 0 || !slices.Equal(document.RequiredBindings, []string{"expected_revision"}) {
		t.Fatalf("payroll's limit in the archive: %v %s", err, body)
	}

	destination, destinationToken := directory("limits-destination")
	if page, err = db.Partners(ctx, destination, "", 100); err != nil {
		t.Fatal(err)
	}
	value := func(v any) json.RawMessage {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	restore := func(token string, members map[string]map[string]json.RawMessage) (map[string]estateRestoreOutcome, error) {
		t.Helper()
		bindings := filepath.Join(dir, secure.NewID()+".json")
		if err := os.WriteFile(bindings, value(estateBindings{Schema: 1, Estate: exported.SHA256, Members: members, References: map[string]workflow.Reference{}}), 0o600); err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		err := runEstateRestore([]string{"-tenant", destination.Tenant, "-partner", destination.Partner, "-token-file", token, "-dsn-file", runtimeRef, "-storage", storage,
			"-input", archive, "-bindings-file", bindings}, &out)
		var report estateRestoreReport
		if json.Unmarshal(out.Bytes(), &report) != nil {
			t.Fatalf("estate-restore: %v %s", err, out.Bytes())
		}
		got := map[string]estateRestoreOutcome{}
		for _, m := range report.Members {
			got[m.Name] = m
		}
		return got, err
	}
	revision := func(n int64) map[string]json.RawMessage {
		return map[string]json.RawMessage{"expected_revision": value(n)}
	}

	// Nothing bound: the report says what each limit needs, and nobody in the
	// destination is limited.
	got, err := restore(destinationToken, nil)
	if err != nil || got[payrollLimit].Outcome != "unbound" || !strings.Contains(got[payrollLimit].Detail, "bind expected_revision") ||
		got[ownLimit].Outcome != "unbound" || len(limits(destination)) != 0 ||
		got[ruleMember].Outcome != "unbound" || !strings.Contains(got[ruleMember].Detail, "every partner") || rule(destination) != nil {
		t.Fatalf("a restore without bindings: %v %+v", err, got)
	}
	// Bound, but the partner it is for was not restored; and one for a
	// partner that the archive does not carry at all.
	got, err = restore(destinationToken, map[string]map[string]json.RawMessage{claimsLimit: revision(0), maintainedLimit: revision(0)})
	if err != nil || got[claimsLimit].Outcome != "waiting" || !strings.Contains(got[claimsLimit].Detail, "restore partner "+claims) ||
		got[maintainedLimit].Outcome != "unbound" || !strings.Contains(got[maintainedLimit].Detail, "partner-storage-limit") || len(limits(destination)) != 0 {
		t.Fatalf("limits whose partner is not there: %v %+v", err, got)
	}
	// The destination already limits its own partner. A decision that did not
	// see that limit is refused and changes nothing.
	setLimit(destination, "destination-own", destination.Partner, store.PartnerStorageCommand{MaxBytes: number(77)})
	got, err = restore(destinationToken, map[string]map[string]json.RawMessage{ownLimit: revision(0)})
	if !errors.Is(err, errEstateRestore) || got[ownLimit].Outcome != "refused" || *limits(destination)[destination.Partner].MaxBytes != 77 {
		t.Fatalf("a limit that nobody reviewed was replaced: %v %+v", err, got)
	}
	// Nor does a rule replace one that nobody reviewed.
	setRule(destination, "destination-rule", store.PartnerStorageCommand{MaxObjects: number(50)})
	got, err = restore(destinationToken, map[string]map[string]json.RawMessage{ruleMember: revision(0)})
	if now := rule(destination); !errors.Is(err, errEstateRestore) || got[ruleMember].Outcome != "refused" || now.Revision != 1 || now.MaxBytes != nil {
		t.Fatalf("a rule that nobody reviewed was replaced: %v %+v", err, got)
	}
	// An account manager who is no tenant administrator cannot set any.
	managerToken, managerHash := newToken("manager")
	if _, err = db.ChangeAccount(ctx, destination, "estate-limits-manager", store.AccountCommand{Operation: "create", ID: secure.NewID(), CredentialHash: managerHash,
		Policy: &store.AccountPolicy{Label: "manager", Root: "/", Permissions: slices.Clone(store.DefaultPermissions)}}); err != nil {
		t.Fatal(err)
	}
	got, err = restore(managerToken, map[string]map[string]json.RawMessage{ownLimit: revision(1)})
	if !errors.Is(err, errEstateRestore) || got[ownLimit].Outcome != "refused" || *limits(destination)[destination.Partner].MaxBytes != 77 {
		t.Fatalf("an account manager set a limit: %v %+v", err, got)
	}

	// The rule alone, bound to the one it replaces.
	got, err = restore(destinationToken, map[string]map[string]json.RawMessage{ruleMember: revision(1)})
	if err != nil || got[ruleMember].Outcome != "restored" || got[ruleMember].PartnerID != "" || got[ruleMember].LimitRevision != 2 {
		t.Fatalf("the restored rule: %v %+v", err, got)
	}
	// The rule holds at once, for the files of a partner whose own limit
	// speaks only of bytes: two, and no third.
	for i, want := range []error{nil, nil, custody.ErrPartnerCapacity} {
		data := []byte{byte(i)}
		if _, _, err := service.Accept(ctx, destination, "under-the-rule-"+string(rune('a'+i)), 1, secure.Digest(data), bytes.NewReader(data)); !errors.Is(err, want) || want == nil && err != nil {
			t.Fatal("file", i+1, "under the restored rule", err)
		}
	}
	// Payroll and its limit move together, and the exporting partner's limit
	// replaces the reviewed one of the partner that runs the restore.
	newPayroll := secure.NewID()
	newPayrollToken, newPayrollHash := newToken("new-payroll")
	reviewed := map[string]map[string]json.RawMessage{
		"partners/" + payroll + ".json": {"partner_id": value(newPayroll), "admin_id": value(secure.NewID()), "--new-token-file": value(newPayrollToken),
			"permissions": value([]string{"accounts_manage", "admin", "list", "read", "write"}), "expected_authority_revision": value(page.Authority), "expected_tenant_revision": value(page.TenantRevision)},
		payrollLimit: revision(0), ownLimit: revision(1), ruleMember: revision(1),
	}
	got, err = restore(destinationToken, reviewed)
	if err != nil || got[payrollLimit].Outcome != "restored" || got[payrollLimit].PartnerID != newPayroll || got[payrollLimit].LimitRevision != 1 ||
		got[ownLimit].Outcome != "restored" || got[ownLimit].PartnerID != destination.Partner || got[ownLimit].LimitRevision != 2 ||
		got[ruleMember].Outcome != "replayed" {
		t.Fatalf("estate-restore: %v %+v", err, got)
	}
	exact := func() {
		t.Helper()
		now := limits(destination)
		moved, own := now[newPayroll], now[destination.Partner]
		if len(now) != 2 || moved == nil || moved.Revision != 1 || *moved.MaxBytes != 1000 || *moved.MaxObjects != 7 ||
			own.Revision != 2 || *own.MaxBytes != 2000 || own.MaxObjects != nil {
			t.Fatalf("the destination's limits %+v %+v of %d", moved, own, len(now))
		}
		if all := rule(destination); all == nil || all.Revision != 2 || *all.MaxBytes != 5000 || *all.MaxObjects != 2 {
			t.Fatalf("the destination's rule %+v", all)
		}
	}
	exact()
	// It holds at once on this storage, for the new partner's own administrator.
	accept := func(key string, size int) error {
		data := bytes.Repeat([]byte("x"), size)
		_, _, err := service.Accept(ctx, store.Scope{Tenant: destination.Tenant, Partner: newPayroll, TokenHash: newPayrollHash}, key, int64(size), secure.Digest(data), bytes.NewReader(data))
		return err
	}
	if err = accept("within-the-limit", 900); err != nil {
		t.Fatal("a file within the restored limit", err)
	}
	if err = accept("beyond-the-limit", 200); !errors.Is(err, custody.ErrPartnerCapacity) {
		t.Fatal("a file beyond the restored limit", err)
	}
	// Again: the same decisions, not new ones.
	got, err = restore(destinationToken, reviewed)
	if err != nil || got[payrollLimit].Outcome != "replayed" || got[ownLimit].Outcome != "replayed" || got[ruleMember].Outcome != "replayed" || got[payrollLimit].PartnerID != newPayroll {
		t.Fatalf("estate-restore again: %v %+v", err, got)
	}
	exact()
}

package custody

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	secure "github.com/ctlplne/freightctl/internal/crypto"
)

func putFor(t *testing.T, d *Disk, tenant, partner string, size int, maximum int64) (string, error) {
	t.Helper()
	name := Name(tenant, partner, secure.NewID())
	body, n, digest := sample(size)
	return name, d.Stage(name, body, n, digest, maximum)
}

// TestOnePartnerCannotTakeTheTenantsPart: a tenant lets one of its partners
// hold less than the tenant itself may. That partner is refused at its own
// limit, in bytes and in files, and gets room back by deleting; the tenant's
// other partners and the same partner number under another tenant go on.
func TestOnePartnerCannotTakeTheTenantsPart(t *testing.T) {
	d, path := tallyStore(t)
	d.percent, d.objects = 50, 20
	tenant, stranger, greedy, modest, few := secure.NewID(), secure.NewID(), secure.NewID(), secure.NewID(), secure.NewID()
	const store = 1000
	if _, err := d.SetTenantLimits([]TenantLimit{{Tenant: tenant, Partner: greedy, Bytes: 200}, {Tenant: tenant, Partner: few, Objects: 1}}); err != nil {
		t.Fatal(err)
	}
	other, err := OpenExisting(path) // another process, as far as the store can tell
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	other.percent, other.objects = 50, 20
	first, err := putFor(t, other, tenant, greedy, 150, store)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		say             string
		tenant, partner string
		size            int
		want            error
	}{
		{"past the partner's limit", tenant, greedy, 51, ErrPartnerCapacity},
		{"up to it", tenant, greedy, 50, nil},
		{"the same partner number under another tenant", stranger, greedy, 300, nil},
		{"another partner of the tenant", tenant, modest, 290, nil},
		{"the tenant's own limit, whatever the partner's is", tenant, modest, 11, ErrTenantCapacity},
		{"its one file", tenant, few, 1, nil},
		{"a second file", tenant, few, 0, ErrPartnerCapacity},
	} {
		if _, err := putFor(t, other, c.tenant, c.partner, c.size, store); !errors.Is(err, c.want) || c.want == nil && err != nil {
			t.Fatal(c.say, err)
		}
	}
	if err = d.Capacity(Name(tenant, greedy, secure.NewID()), 1, store); !errors.Is(err, ErrPartnerCapacity) || !errors.Is(err, ErrCapacity) || errors.Is(err, ErrTenantCapacity) {
		t.Fatal("the question whether one byte more fits", err)
	}
	exact(t, d, path, "refusals")

	whole, each, counted, err := other.Shares(tenant, []string{modest, greedy, few, stranger}, store)
	if err != nil || !counted || whole != (Share{Bytes: 491, Objects: 4, MaxBytes: 500, MaxObjects: 10}) ||
		!reflect.DeepEqual(each, []Share{{Bytes: 290, Objects: 1}, {Bytes: 200, Objects: 2, MaxBytes: 200}, {Bytes: 1, Objects: 1, MaxObjects: 1}, {}}) {
		t.Fatal(whole, each, counted, err)
	}
	list, err := d.Tenants()
	if err != nil || len(list) != 2 || list[0] != (TenantUse{Tenant: tenant, Bytes: 491, Objects: 4}) {
		t.Fatal("a partner is no tenant", list, err)
	}

	// An arriving file counts for its partner from the start and as it grows.
	if err = d.remove(first); err != nil {
		t.Fatal(err)
	}
	in, err := d.reserve(Name(tenant, greedy, secure.NewID()), 100, store)
	if err != nil {
		t.Fatal("room it gave back", err)
	}
	if err = in.grow(151, store); !errors.Is(err, ErrPartnerCapacity) {
		t.Fatal("growing past the limit", err)
	}
	if err = in.grow(150, store); err != nil {
		t.Fatal(err)
	}
	in.discard()
	if _, err = d.Recount(t.Context()); err != nil {
		t.Fatal(err)
	}
	exact(t, other, path, "a file that grew, and a recount")

	// Without a limit the partner is held by the tenant's alone.
	if _, err = d.SetTenantLimits(nil); err != nil {
		t.Fatal(err)
	}
	if _, err = putFor(t, other, tenant, greedy, 151, store); err != nil {
		t.Fatal("a limit that was taken back", err)
	}
	exact(t, d, path, "a lifted limit")
}

// TestOneRuleForEveryPartner: with a rule each partner may hold so much, also
// one that comes later, and none of them pays for what another holds. A
// partner's own number, larger or smaller, replaces the rule's, and a number
// it does not have leaves the rule's in force. Other tenants have no such
// rule, and the tenant itself is not a partner.
func TestOneRuleForEveryPartner(t *testing.T) {
	d, path := tallyStore(t)
	d.percent, d.objects = 90, 50
	tenant, stranger := secure.NewID(), secure.NewID()
	plain, larger, smaller, few := secure.NewID(), secure.NewID(), secure.NewID(), secure.NewID()
	const store = 2000
	limits := []TenantLimit{{Tenant: tenant, EveryPartner: true, Bytes: 100, Objects: 3}, {Tenant: tenant, Partner: larger, Bytes: 300},
		{Tenant: tenant, Partner: smaller, Bytes: 40, Objects: 9}, {Tenant: tenant, Partner: few, Objects: 1}}
	if changed, err := d.SetTenantLimits(limits); err != nil || !changed {
		t.Fatal(changed, err)
	}
	other, err := OpenExisting(path)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	other.percent, other.objects = 90, 50
	for _, c := range []struct {
		say             string
		tenant, partner string
		size            int
		want            error
	}{
		{"past the rule", tenant, plain, 101, ErrPartnerCapacity},
		{"up to it", tenant, plain, 80, nil},
		{"another partner has its own part", tenant, secure.NewID(), 100, nil},
		{"past the rule, within its own", tenant, larger, 298, nil},
		{"past its own", tenant, larger, 3, ErrPartnerCapacity},
		{"within the rule, past its own", tenant, smaller, 41, ErrPartnerCapacity},
		{"its one file", tenant, few, 60, nil},
		{"a second one", tenant, few, 0, ErrPartnerCapacity},
		{"another tenant", stranger, plain, 101, nil},
		{"files count too", tenant, larger, 1, nil},
		{"the third of three", tenant, larger, 0, nil},
		{"a fourth, which only the rule forbids", tenant, larger, 0, ErrPartnerCapacity},
	} {
		if _, err := putFor(t, other, c.tenant, c.partner, c.size, store); !errors.Is(err, c.want) || c.want == nil && err != nil {
			t.Fatal(c.say, err)
		}
	}
	whole, each, counted, err := d.Shares(tenant, []string{plain, larger, smaller, few}, store)
	if err != nil || !counted || whole != (Share{Bytes: 539, Objects: 6, MaxBytes: 1800, MaxObjects: 45}) ||
		!reflect.DeepEqual(each, []Share{{80, 1, 100, 3}, {299, 3, 300, 3}, {0, 0, 40, 9}, {60, 1, 100, 1}}) {
		t.Fatal(whole, each, counted, err)
	}
	// The rule brings partners near a limit that nobody gave them by name.
	near, err := d.NearLimit(tenant, "", store)
	if err != nil || len(near) != 4 || near[3] != (Near{Partner: plain, Part: 0.8}) {
		t.Fatal(near, err)
	}
	for _, n := range near[:3] {
		if n.Part != 1 {
			t.Fatal(near)
		}
	}
	if near, err = d.NearLimit(tenant, plain, store); err != nil || len(near) != 1 {
		t.Fatal(near, err)
	}
	if near, err = d.NearLimit(stranger, "", store); err != nil || len(near) != 0 {
		t.Fatal("another tenant's partners", near, err)
	}
	if list, err := d.Tenants(); err != nil || len(list) != 2 || list[0] != (TenantUse{Tenant: tenant, Bytes: 539, Objects: 6}) {
		t.Fatal("the rule is not the tenant's own limit", list, err)
	}
	if changed, err := d.SetTenantLimits(limits[1:]); err != nil || !changed {
		t.Fatal(changed, err)
	}
	if _, err = putFor(t, other, tenant, plain, 101, store); err != nil {
		t.Fatal("a rule that was taken back", err)
	}
	exact(t, d, path, "a rule and its end")
}

// TestAPartnerLimitLargerThanTheStoreMakesNoRoom: nor does it count as one.
func TestAPartnerLimitLargerThanTheStoreMakesNoRoom(t *testing.T) {
	d, _ := tallyStore(t)
	tenant, partner := secure.NewID(), secure.NewID()
	if _, err := d.SetTenantLimits([]TenantLimit{{Tenant: tenant, Partner: partner, Bytes: 5000}}); err != nil {
		t.Fatal(err)
	}
	if _, err := putFor(t, d, tenant, partner, 1001, 1000); !errors.Is(err, ErrCapacity) || errors.Is(err, ErrPartnerCapacity) {
		t.Fatal(err)
	}
	if _, each, _, err := d.Shares(tenant, []string{partner}, 1000); err != nil || each[0] != (Share{}) {
		t.Fatal(each, err)
	}
}

// TestATallyFromBeforeThePartners: a program from before the partners' lines
// may still run beside this one while an installation is upgraded. It reads
// this one's lines and this one reads its. What it leaves behind says that
// nobody counted the partners, so that no partner is refused, and no limit
// thought kept, on a number that is not known. A recount puts it right.
func TestATallyFromBeforeThePartners(t *testing.T) {
	d, path := tallyStore(t)
	tenant, greedy := secure.NewID(), secure.NewID()
	if _, err := d.SetTenantLimits([]TenantLimit{{Tenant: tenant, Partner: greedy, Bytes: 500}}); err != nil {
		t.Fatal(err)
	}
	if _, err := putFor(t, d, tenant, greedy, 400, 1000); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(path, UsageName)
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	// How the older program reads the line that names the set.
	line, whole := openLine(raw[tallyLine:tenantRows])
	var set string
	var counted bool
	if n, err := fmt.Sscanf(line, tenantSet+" set %s counted %t", &set, &counted); !whole || err != nil || n != 2 || len(set) != 36 || !counted {
		t.Fatal("the older program cannot read", line, err)
	}
	// And how it writes them anew after a recount of its own.
	before := raw[:tallyLine:tallyLine]
	before = append(before, sealLine(fmt.Sprintf("%s set %s counted %t", tenantSet, secure.NewID(), true))...)
	before = append(before, (&tenantUse{bytes: 400, objects: 1}).encode(tenant)...)
	if err = os.WriteFile(file, before, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, counted, err = d.Shares(tenant, []string{greedy}, 1000); err != nil || counted {
		t.Fatal("partners nobody counted", counted, err)
	}
	if list, err := d.NearLimit(tenant, "", 1000); !errors.Is(err, ErrTenantsUncounted) || list != nil {
		t.Fatal("nobody near a limit before the count", list, err)
	}
	if list, err := d.Tenants(); err != nil || len(list) != 1 || list[0].Bytes != 400 {
		t.Fatal("the tenants it did count", list, err)
	}
	if _, err = putFor(t, d, tenant, greedy, 101, 1000); err != nil {
		t.Fatal("refused for a share nobody knows", err)
	}
	if _, err = d.Recount(t.Context()); err != nil {
		t.Fatal(err)
	}
	exact(t, d, path, "the first recount")
	if _, err = putFor(t, d, tenant, greedy, 0, 1000); !errors.Is(err, ErrPartnerCapacity) {
		t.Fatal("over its limit", err)
	}
	if _, each, counted, err := d.Shares(tenant, []string{greedy}, 1000); err != nil || !counted || each[0] != (Share{Bytes: 501, Objects: 2, MaxBytes: 500}) {
		t.Fatal(each, counted, err)
	}
	if list, err := d.NearLimit(tenant, greedy, 1000); err != nil || len(list) != 1 || list[0].Part < 1 {
		t.Fatal(list, err)
	}
}

// TestTheLongestLineFits: a line that does not would panic, or run into the
// next one.
func TestTheLongestLineFits(t *testing.T) {
	name := secure.NewID() + "_" + secure.NewID()
	most := &tenantUse{bytes: unlimited, objects: unlimited, pass: secure.NewID(), passBytes: unlimited, passObjects: unlimited}
	if holder, u, ok := decodeTenantUse(most.encode(name)); !ok || holder != name || *u != *most {
		t.Fatal(holder, u, ok)
	}
}

// TestTheCopyKeepsPartnersApart: a program that knows only the tenants' list
// must not take a partner's limit for the whole tenant's.
func TestTheCopyKeepsPartnersApart(t *testing.T) {
	tenant, partner := secure.NewID(), secure.NewID()
	limits := []TenantLimit{{Tenant: tenant, Partner: partner, Bytes: 5}, {Tenant: tenant, Objects: 7}}
	data, err := encodeLimits(limits)
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"format":"freightctl-tenant-limits-v1","tenants":[{"tenant_id":"` + tenant + `","max_objects":7}],"partners":[{"tenant_id":"` + tenant + `","partner_id":"` + partner + `","max_bytes":5}]}`; string(data) != want {
		t.Fatalf("%s\n%s", data, want)
	}
	if own := decodeLimits(data); len(own) != 2 || own[tenant] != limits[1] || own[tenant+"_"+partner] != limits[0] {
		t.Fatal(own)
	}
	if data, err = encodeLimits(nil); err != nil || string(data) != `{"format":"freightctl-tenant-limits-v1","tenants":[]}` {
		t.Fatalf("%s %v", data, err)
	}
	// The rule for every partner stands in a list that older programs, which
	// refuse a partners' line without a partner, pass over.
	rule := TenantLimit{Tenant: tenant, EveryPartner: true, Bytes: 9}
	if data, err = encodeLimits(append(limits, rule)); err != nil || !strings.HasSuffix(string(data), `"max_bytes":5}],"partner_rules":[{"tenant_id":"`+tenant+`","max_bytes":9}]}`) {
		t.Fatalf("%s %v", data, err)
	}
	if own := decodeLimits(data); len(own) != 3 || own[tenant+"_"] != rule || own[tenant] != limits[1] {
		t.Fatal(own)
	}
	if own := decodeLimits([]byte(strings.Replace(string(data), `"max_bytes":9`, `"max_bytes":9,"partner_id":"`+partner+`"`, 1))); own != nil {
		t.Error("accepted a rule for one partner")
	}
	for _, wrong := range [][]TenantLimit{{rule, rule}, {{Tenant: tenant, Partner: partner, EveryPartner: true, Bytes: 5}}, {limits[0], limits[0]}, {{Tenant: tenant, Partner: "somebody", Bytes: 5}}, {{Tenant: tenant, Partner: partner, Objects: -1}}} {
		if _, err := encodeLimits(wrong); err == nil {
			t.Error("accepted", wrong)
		}
	}
	for _, wrong := range []string{
		strings.Replace(string(mustEncode(t, limits)), `"max_objects":7`, `"max_objects":7,"partner_id":"`+partner+`"`, 1),
		strings.Replace(string(mustEncode(t, limits)), `"partner_id":"`+partner+`",`, "", 1),
	} {
		if own := decodeLimits([]byte(wrong)); own != nil {
			t.Error("accepted", wrong)
		}
	}
}

func mustEncode(t *testing.T, limits []TenantLimit) []byte {
	t.Helper()
	data, err := encodeLimits(limits)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

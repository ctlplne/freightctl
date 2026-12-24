package custody

import (
	"reflect"
	"testing"

	secure "github.com/ctlplne/freightctl/internal/crypto"
)

// TestNearLimitListsWhoRunsOutOfRoom: from 80 percent of its bytes or of its
// files on, whichever is closer to the end, a tenant or partner is listed,
// the fullest first. Nobody is listed for having no limit, for having used
// nothing of a small one, or in another tenant's list.
func TestNearLimitListsWhoRunsOutOfRoom(t *testing.T) {
	d, _ := tallyStore(t)
	const store = 100000
	d.percent, d.objects = 100, 1000
	tenant, stranger := secure.NewID(), secure.NewID()
	below, near, files, full, over, unused, free := secure.NewID(), secure.NewID(), secure.NewID(), secure.NewID(), secure.NewID(), secure.NewID(), secure.NewID()
	put := func(tenant, partner string, sizes ...int) {
		t.Helper()
		for _, size := range sizes {
			if _, err := putFor(t, d, tenant, partner, size, store); err != nil {
				t.Fatal(err)
			}
		}
	}
	put(tenant, below, 799)
	put(tenant, near, 800)
	put(tenant, files, 1, 1, 1, 1, 1, 1, 1, 1, 1)
	put(tenant, full, 1000)
	put(tenant, over, 3000)
	put(tenant, free, 5000)
	put(stranger, near, 999)
	limits := []TenantLimit{{Tenant: tenant, Partner: below, Bytes: 1000}, {Tenant: tenant, Partner: near, Bytes: 1000, Objects: 2}, {Tenant: tenant, Partner: files, Bytes: 1000, Objects: 10},
		{Tenant: tenant, Partner: full, Bytes: 1000}, {Tenant: tenant, Partner: over, Bytes: 1000}, {Tenant: tenant, Partner: unused, Objects: 1}, {Tenant: stranger, Partner: near, Bytes: 1000}}
	if _, err := d.SetTenantLimits(limits); err != nil {
		t.Fatal(err)
	}
	look := func(say, partner string, want ...Near) {
		t.Helper()
		got, err := d.NearLimit(tenant, partner, store)
		if err != nil || len(got) != len(want) || len(want) > 0 && !reflect.DeepEqual(got, want) {
			t.Fatal(say, got, err)
		}
	}
	all := []Near{{Partner: over, Part: 3}, {Partner: full, Part: 1}, {Partner: files, Part: 0.9, Files: true}, {Partner: near, Part: 0.8}}
	look("all partners", "", all...)
	look("one partner", near, all[3])
	look("one partner that has room", below)
	look("a partner without a limit", free)
	look("nobody", secure.NewID())

	// 10,608 bytes in all. A limit of its own, or a share of the storage,
	// can be what the tenant itself comes near to.
	if _, err := d.SetTenantLimits(append(limits, TenantLimit{Tenant: tenant, Bytes: 10608})); err != nil {
		t.Fatal(err)
	}
	look("the tenant's own limit", "", all[0], Near{Part: 1}, all[1], all[2], all[3])
	look("is not a partner's business", near, all[3])
	if _, err := d.SetTenantLimits(nil); err != nil {
		t.Fatal(err)
	}
	look("no limit at all", "")
	d.percent = 12
	look("the tenant's share of the storage", "", Near{Part: 10608.0 / 12000})
	d.percent = 14
	look("a larger share", "")

	for n, want := range map[Near]string{
		{Part: 0.8}: "near_limit: 80 percent of the bytes the tenant may store",
		{Partner: near, Part: 0.9999, Files: true}: "near_limit: 99 percent of the files the partner may store",
		{Partner: near, Part: 1}:                   "full: all of the bytes the partner may store",
		{Part: 3, Files: true}:                     "full: all of the files the tenant may store",
	} {
		if got := n.detail(); got != want {
			t.Fatal(got)
		}
	}
}

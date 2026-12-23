package custody

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/protectedfs"
)

// TestATenantsOwnLimitReplacesTheGeneralRule: one tenant may hold more than
// the others, one less, in bytes and in files, for every process that uses
// the store and from the next file on.
func TestATenantsOwnLimitReplacesTheGeneralRule(t *testing.T) {
	d, path := tallyStore(t)
	d.percent, d.objects = 40, 10
	other, err := OpenExisting(path) // another process, as far as the store can tell
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	other.percent, other.objects = 40, 10
	large, small, few, ordinary := secure.NewID(), secure.NewID(), secure.NewID(), secure.NewID()
	const store = 1000
	if _, err = put(t, other, small, 100, store); err != nil {
		t.Fatal(err)
	}
	limits := []TenantLimit{{Tenant: large, Bytes: 600}, {Tenant: small, Bytes: 50}, {Tenant: few, Objects: 1}}
	if changed, err := d.SetTenantLimits(limits); err != nil || !changed {
		t.Fatal(changed, err)
	}
	if changed, err := other.SetTenantLimits([]TenantLimit{limits[2], limits[0], limits[1]}); err != nil || changed {
		t.Fatal("the same limits again", changed, err)
	}
	for _, c := range []struct {
		say    string
		tenant string
		size   int
		want   error
	}{
		{"a tenant without a limit of its own", ordinary, 401, ErrTenantCapacity},
		{"the same within the general rule", ordinary, 100, nil},
		{"more than the general rule allows", large, 600, nil},
		{"more than its own limit", large, 1, ErrTenantCapacity},
		{"a tenant that already holds more than its new limit", small, 0, ErrTenantCapacity},
		{"its one file", few, 10, nil},
		{"a second file", few, 0, ErrTenantCapacity},
	} {
		if _, err := put(t, other, c.tenant, c.size, store); !errors.Is(err, c.want) || c.want == nil && err != nil {
			t.Fatal(c.say, err)
		}
	}
	list, err := other.Tenants()
	if err != nil || len(list) != 4 || list[0] != (TenantUse{Tenant: large, Bytes: 600, Objects: 1, MaxBytes: 600}) {
		t.Fatalf("%+v %v", list, err)
	}
	full := map[string]float64{large: 1, small: 2, few: 1, ordinary: 0.25}
	for _, u := range list {
		if got := d.Fullness(u, store); got != full[u.Tenant] {
			t.Fatal("how full", u, got)
		}
	}

	// Without a general rule only the tenants with limits have one, and an
	// operator sees them before they store anything.
	d.percent, other.percent = 100, 100
	fresh := secure.NewID()
	if _, err = d.SetTenantLimits([]TenantLimit{{Tenant: fresh, Bytes: 5}}); err != nil {
		t.Fatal(err)
	}
	if _, err = put(t, other, fresh, 6, store); !errors.Is(err, ErrTenantCapacity) {
		t.Fatal("a limit where there is no general rule", err)
	}
	if _, err = put(t, other, small, 100, store); err != nil {
		t.Fatal("a limit that was taken back", err)
	}
	if list, err = other.Tenants(); err != nil || len(list) != 5 || list[4] != (TenantUse{Tenant: fresh, MaxBytes: 5}) || d.Fullness(list[0], store) != 0 {
		t.Fatalf("%+v %v", list, err)
	}
	// The copy is no file of anybody's, and neither is one half-written.
	if err = os.WriteFile(filepath.Join(path, newLimitsName), []byte("half"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err = d.Recount(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, objects, err := d.Usage(); err != nil || objects != 5 {
		t.Fatal("objects", objects, err)
	}
	if changed, err := d.SetTenantLimits(nil); err != nil || !changed {
		t.Fatal("over a half-written copy", changed, err)
	}
	if _, err = put(t, other, fresh, 6, store); err != nil {
		t.Fatal("no limits any more", err)
	}
}

// TestALostCopyOfTheLimitsIsWrittenAnew: what is no copy counts as none, one
// that is not private is refused, and the next refresh repairs either.
func TestALostCopyOfTheLimitsIsWrittenAnew(t *testing.T) {
	d, path := tallyStore(t)
	tenant, copied := secure.NewID(), filepath.Join(path, LimitsName)
	limits := []TenantLimit{{Tenant: tenant, Bytes: 5}}
	for _, damage := range []func() error{
		func() error { return os.Remove(copied) },
		func() error { return os.WriteFile(copied, []byte(`{"format":"freightctl-tena`), 0o600) },
		func() error { return os.WriteFile(copied, nil, 0o600) },
	} {
		if _, err := d.SetTenantLimits(limits); err != nil {
			t.Fatal(err)
		}
		if _, err := put(t, d, tenant, 6, 1000); !errors.Is(err, ErrTenantCapacity) {
			t.Fatal(err)
		}
		if err := damage(); err != nil {
			t.Fatal(err)
		}
		if _, err := put(t, d, secure.NewID(), 6, 1000); err != nil {
			t.Fatal("the store stands still without its copy", err)
		}
		if changed, err := d.SetTenantLimits(limits); err != nil || !changed {
			t.Fatal("not repaired", changed, err)
		}
	}
	if runtime.GOOS != "windows" { // whose files have access lists, not these bits
		if err := os.Chmod(copied, 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := put(t, d, secure.NewID(), 6, 1000); !errors.Is(err, protectedfs.ErrPrivacy) {
			t.Fatal("trusted a copy that is not private", err)
		}
		if changed, err := d.SetTenantLimits(limits); err != nil || !changed {
			t.Fatal("not repaired", changed, err)
		}
		if _, err := put(t, d, secure.NewID(), 6, 1000); err != nil {
			t.Fatal(err)
		}
	}
	for _, wrong := range [][]TenantLimit{{{Tenant: "somebody", Bytes: 5}}, {{Tenant: tenant, Bytes: -1}}, {{Tenant: tenant, Bytes: 5}, {Tenant: tenant, Bytes: 6}}} {
		if _, err := d.SetTenantLimits(wrong); err == nil {
			t.Fatal("accepted", wrong)
		}
	}
}

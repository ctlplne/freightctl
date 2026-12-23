package custody

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
)

func put(t *testing.T, d *Disk, tenant string, size int, maximum int64) (string, error) {
	t.Helper()
	name := Name(tenant, secure.NewID(), secure.NewID())
	body, n, digest := sample(size)
	return name, d.Stage(name, body, n, digest, maximum)
}

// TestNoTenantTakesMoreThanItsPart: a tenant is refused at its own limit in
// bytes and in files, while others go on, and gets room back by deleting.
func TestNoTenantTakesMoreThanItsPart(t *testing.T) {
	d, path := tallyStore(t)
	d.percent, d.objects = 40, 10
	greedy, other := secure.NewID(), secure.NewID()
	const store = 1000
	first, err := put(t, d, greedy, 300, store)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = put(t, d, greedy, 100, store); err != nil {
		t.Fatal("up to its limit", err)
	}
	if _, err = put(t, d, greedy, 1, store); !errors.Is(err, ErrTenantCapacity) || !errors.Is(err, ErrCapacity) {
		t.Fatal("one byte more", err)
	}
	if err = d.Capacity(Name(greedy, other, other), 1, store); !errors.Is(err, ErrTenantCapacity) {
		t.Fatal("the question whether one byte more fits", err)
	}
	if _, err = put(t, d, other, 400, store); err != nil {
		t.Fatal("another tenant pays for it", err)
	}
	if _, err = put(t, d, secure.NewID(), 201, store); !errors.Is(err, ErrCapacity) || errors.Is(err, ErrTenantCapacity) {
		t.Fatal("a full store is another refusal", err)
	}
	exact(t, d, path, "refusals")

	// An arriving file counts from the start, also while it grows.
	if err = d.remove(first); err != nil {
		t.Fatal(err)
	}
	in, err := d.reserve(Name(greedy, other, secure.NewID()), 200, store)
	if err != nil {
		t.Fatal("room it gave back", err)
	}
	if err = in.grow(300, store); err != nil {
		t.Fatal(err)
	}
	if err = in.grow(301, store); !errors.Is(err, ErrTenantCapacity) {
		t.Fatal("growing past the limit", err)
	}
	in.discard()
	exact(t, d, path, "a file that grew")

	// Ten files fit, four of them for one tenant.
	for i := range 4 {
		if _, err = put(t, d, greedy, 0, store); (i < 3) != (err == nil) || i == 3 && !errors.Is(err, ErrTenantCapacity) {
			t.Fatal("file", i+2, err)
		}
	}
	d.percent = 100
	if _, err = put(t, d, greedy, 500, store); err != nil {
		t.Fatal("no limit of its own", err)
	}
	exact(t, d, path, "a lifted limit")
	list, err := d.Tenants()
	if err != nil || len(list) != 2 || list[0].Tenant != greedy || list[0].Bytes != 600 || list[1].Bytes != 400 {
		t.Fatal("the largest first", list, err)
	}
}

// TestATallyFromBeforeTheTenants: the first change after an upgrade reads no
// directory and refuses nobody for a share that is not known. A recount
// brings the limit into force.
func TestATallyFromBeforeTheTenants(t *testing.T) {
	d, path := tallyStore(t)
	d.percent = 50
	greedy := secure.NewID()
	if _, err := put(t, d, greedy, 500, 1000); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(path, UsageName)
	if err := os.Truncate(file, tallyLine); err != nil {
		t.Fatal(err)
	}
	// A file the tally does not know shows whether anything is counted.
	stray := filepath.Join(path, object())
	if err := os.WriteFile(stray, make([]byte, 100), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := put(t, d, greedy, 10, 1000); err != nil {
		t.Fatal("refused for a share nobody knows", err)
	}
	if bytes, _, err := d.Usage(); err != nil || bytes != 510 {
		t.Fatal("the upgrade counted the store in the middle of an upload", bytes, err)
	}
	if _, err := d.Tenants(); !errors.Is(err, ErrTenantsUncounted) {
		t.Fatal(err)
	}
	if err := os.Remove(stray); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Recount(t.Context()); err != nil {
		t.Fatal(err)
	}
	exact(t, d, path, "the first recount")
	if _, err := put(t, d, greedy, 1, 1000); !errors.Is(err, ErrTenantCapacity) {
		t.Fatal(err)
	}
}

// TestADamagedTenantLine: it refuses nobody and stops nobody. The tenants
// count again after the next recounts.
func TestADamagedTenantLine(t *testing.T) {
	d, path := tallyStore(t)
	d.percent = 50
	greedy, other := secure.NewID(), secure.NewID()
	for _, tenant := range []string{greedy, other} {
		if _, err := put(t, d, tenant, 500, 2000); err != nil {
			t.Fatal(err)
		}
	}
	second, err := OpenExisting(path) // has not seen any line yet
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	second.percent = 50
	f, err := os.OpenFile(filepath.Join(path, UsageName), os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.WriteAt([]byte("tenant ?"), tenantRows); err != nil {
		t.Fatal(err)
	}
	f.Close()
	for _, disk := range []*Disk{second, d} {
		if _, err = put(t, disk, greedy, 10, 2000); err != nil {
			t.Fatal(err)
		}
		if _, err = disk.Tenants(); !errors.Is(err, ErrTenantsUncounted) {
			t.Fatal(err)
		}
	}
	if again, err := d.Recount(t.Context()); err != nil || again == 0 {
		t.Fatal("a recount that could not complete the lines did not say so", again, err)
	}
	if _, err = second.Recount(t.Context()); err != nil {
		t.Fatal(err)
	}
	exact(t, d, path, "two recounts")
	exact(t, second, path, "two recounts, seen by the other process")
	if _, err = put(t, d, greedy, 600, 2000); !errors.Is(err, ErrTenantCapacity) {
		t.Fatal(err)
	}
}

// TestAFullTenantDoesNotKeepTheStoreBusy: a store that is full is counted
// again before it refuses, at most once a minute. A tenant or a partner at
// its limit may ask as often as it likes and causes that far less often.
func TestAFullTenantDoesNotKeepTheStoreBusy(t *testing.T) {
	t.Run("tenant", func(t *testing.T) { fullButNotBusy(t, 50, 0, ErrTenantCapacity) })
	t.Run("partner", func(t *testing.T) { fullButNotBusy(t, 100, 500, ErrPartnerCapacity) })
}

func fullButNotBusy(t *testing.T, percent, partnerBytes int64, full error) {
	d, _ := tallyStore(t)
	d.percent = percent
	greedy, partner := secure.NewID(), secure.NewID()
	if _, err := d.SetTenantLimits([]TenantLimit{{Tenant: greedy, Partner: partner, Bytes: partnerBytes}}); err != nil {
		t.Fatal(err)
	}
	if _, err := putFor(t, d, greedy, partner, 500, 1000); err != nil {
		t.Fatal(err)
	}
	counted := func(ago time.Duration) time.Time {
		at := time.Now().Add(-ago).Truncate(time.Millisecond)
		set(t, d, func(l *tally) { l.counted = at })
		if _, err := putFor(t, d, greedy, partner, 1, 1000); !errors.Is(err, full) {
			t.Fatal(err)
		}
		var now time.Time
		set(t, d, func(l *tally) { now = l.counted })
		if now.Equal(at) {
			return time.Time{}
		}
		return now
	}
	if !counted(5 * time.Minute).IsZero() {
		t.Error("counted again after five minutes")
	}
	if counted(recountOften + time.Minute).IsZero() {
		t.Error("never counted again")
	}
}

// TestARecountTakesOnlyWhatWasAddedDuringIt: what was noted for one that
// died with its process is in the directory by now and must not count again.
func TestARecountTakesOnlyWhatWasAddedDuringIt(t *testing.T) {
	d, path := tallyStore(t)
	tenant, current := secure.NewID(), secure.NewID()
	set(t, d, func(l *tally) { l.pass, l.began = secure.NewID(), time.Now() })
	if _, err := put(t, d, tenant, 100, 1000); err != nil {
		t.Fatal(err)
	}
	set(t, d, func(l *tally) { l.pass = current })
	if _, err := put(t, d, tenant, 50, 1000); err != nil {
		t.Fatal(err)
	}
	// The second recount had read the directory before the last file came.
	if err := d.tallied(false, func(l *ledger) error {
		seen := map[string]*tenantUse{tenant: {bytes: 100, objects: 1}}
		if complete, err := l.settleTenants(&d.tally, seen, current); err != nil || !complete {
			t.Error(complete, err)
		}
		l.pass = ""
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	list, err := d.Tenants()
	if err != nil || len(list) != 1 || list[0] != (TenantUse{Tenant: tenant, Bytes: 150, Objects: 2}) {
		t.Fatal(list, err)
	}
	if _, err = d.Recount(t.Context()); err != nil {
		t.Fatal(err)
	}
	exact(t, d, path, "a recount in peace")
}

// TestARecountMissesNoRename: while a file gets its final name, a reader of
// the directory may see it under neither. Its tenant keeps it all the same.
func TestARecountMissesNoRename(t *testing.T) {
	d, path := tallyStore(t)
	tenant, pass := secure.NewID(), secure.NewID()
	in, err := d.reserve(Name(tenant, secure.NewID(), secure.NewID()), 70, 1000)
	if err != nil {
		t.Fatal(err)
	}
	set(t, d, func(l *tally) { l.pass, l.began = pass, time.Now() })
	body, size, digest := sample(70)
	if err = errors.Join(in.receive(body, size, digest), in.publish(size, digest)); err != nil {
		t.Fatal(err)
	}
	in.keep()
	if err = d.tallied(false, func(l *ledger) error {
		_, err := l.settleTenants(&d.tally, map[string]*tenantUse{}, pass)
		l.pass = ""
		return err
	}); err != nil {
		t.Fatal(err)
	}
	exact(t, d, path, "a rename the recount did not see")
}

func TestATenantsPart(t *testing.T) {
	for _, c := range []struct{ whole, percent, want int64 }{{1000, 40, 400}, {7, 50, 3}, {1 << 62, 100, 1 << 62}, {unlimited, 100, unlimited}, {150, 33, 49}} {
		if got := part(c.whole, c.percent); got != c.want {
			t.Error(c, got)
		}
	}
	tenant, partner := secure.NewID(), secure.NewID()
	name := Name(tenant, partner, secure.NewID())
	for name, want := range map[string]string{name: tenant, incomingPrefix + name: tenant, name + oftpPartialSuffix: tenant, name + pesitPartialSuffix: tenant,
		"": "", "somebody": "", UsageName: "", name[1:]: ""} {
		got, with := holdersOf(name)
		if got != want || with != "" && with != tenant+"_"+partner || (with == "") != (got == "") {
			t.Errorf("%q: %q %q", name, got, with)
		}
	}
	for _, n := range []int64{0, -1, 101} {
		if SetTenantPercent(n) == nil {
			t.Error("accepted", n)
		}
	}
}

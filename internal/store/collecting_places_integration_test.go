//go:build integration

package store

import (
	"errors"
	"testing"

	secure "github.com/ctlplne/freightctl/internal/crypto"
)

// Sixteen collections may run at once in one installation, and four of one
// workspace. So a slow source holds up neither the other partners nor the
// deliveries, which have places of their own.
func TestCollectionsShareTheirPlaces(t *testing.T) {
	ctx, adminPath, runtimePath, passwordPath := migrationDatabase(t)
	if err := Migrate(ctx, adminPath, passwordPath); err != nil {
		t.Fatal(err)
	}
	take := func(scope Scope) (func(), error) {
		t.Helper()
		db, err := Open(ctx, runtimePath) // each a process of its own
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(db.Pool.Close)
		_, release, err := db.CollectionWorkerSlot(ctx, scope)
		if err == nil {
			t.Cleanup(release)
		}
		return release, err
	}
	workspace := func() Scope { return Scope{Tenant: secure.NewID(), Partner: secure.NewID()} }
	busy := workspace()
	var first func()
	for n := range 4 {
		release, err := take(busy)
		if err != nil {
			t.Fatal("place", n, err)
		}
		first = release
	}
	if _, err := take(busy); !errors.Is(err, ErrLimit) {
		t.Fatal("one workspace has more than its share:", err)
	}
	for n := 4; n < 16; n++ {
		if _, err := take(workspace()); err != nil {
			t.Fatal("another workspace, place", n, err)
		}
	}
	if _, err := take(workspace()); !errors.Is(err, ErrLimit) {
		t.Fatal("more than the installation has:", err)
	}
	// All sixteen are taken, and more than half of the places for sending are free, the
	// eight of the busy workspace among them.
	for w, scope := range []Scope{busy, workspace(), workspace()} {
		sender, err := OpenToSend(ctx, runtimePath, 8)
		if err != nil {
			t.Fatal(err)
		}
		defer sender.Pool.Close()
		for n := range 8 {
			_, release, err := sender.DeliveryWorkerSlot(ctx, scope)
			if err != nil {
				t.Fatal("collections hold up a delivery, workspace", w, "place", n, err)
			}
			defer release()
		}
	}
	first()
	if _, err := take(busy); err != nil {
		t.Fatal("a free place:", err)
	}
}

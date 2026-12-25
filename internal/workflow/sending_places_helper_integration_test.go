//go:build integration

package workflow

import (
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/ctlplne/freightctl/internal/store"
)

// fillPlaces takes every sending place that one workspace may still have, as
// other processes would, until free is called.
func fillPlaces(t *testing.T, ctx context.Context, runtime string, scope store.Scope) (free func(), taken int) {
	t.Helper()
	other, err := store.OpenToSend(ctx, runtime, 10)
	if err != nil {
		t.Fatal(err)
	}
	leave := []func(){other.Pool.Close}
	free = sync.OnceFunc(func() {
		for i := range leave {
			leave[len(leave)-1-i]()
		}
	})
	t.Cleanup(free)
	for {
		check, release, err := other.DeliveryWorkerSlot(ctx, scope)
		if errors.Is(err, store.ErrLimit) {
			return free, len(leave) - 1
		}
		if err != nil || check() != nil {
			t.Fatal(err)
		}
		leave = append(leave, release)
	}
}

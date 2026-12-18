package workflow

import (
	"testing"

	"github.com/ctlplne/freightctl/internal/store"
)

// One logical effect always gets the same identifier, every different input
// gets a different one, and each is an ordinary valid ID. Parts are joined
// with a separator no ID contains, so moving text between parts changes the
// result.
func TestDerivedIDIsStableDistinctAndValid(t *testing.T) {
	tenant, partner := "11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222"
	schedule, file := "33333333-3333-4333-8333-333333333333", "44444444-4444-4444-8444-444444444444"
	run := scheduledRunID(tenant, partner, schedule, file)
	if run != scheduledRunID(tenant, partner, schedule, file) || !store.ValidID(run) {
		t.Fatal("a scheduled run ID must be stable and valid:", run)
	}
	seen := map[string]string{run: "original"}
	for name, other := range map[string]string{
		"another file":     scheduledRunID(tenant, partner, schedule, schedule),
		"another schedule": scheduledRunID(tenant, partner, file, file),
		"another partner":  scheduledRunID(tenant, tenant, schedule, file),
		"another tenant":   scheduledRunID(partner, partner, schedule, file),
		"another purpose":  derivedID("workflow-step-delivery", tenant, partner, schedule, file),
		"moved separator":  derivedID("scheduled-workflow-run", tenant+partner, "", schedule, file),
		"step delivery":    derivedID("workflow-step-delivery", tenant, partner, run, "send"),
		"second step":      derivedID("workflow-step-delivery", tenant, partner, run, "send-2"),
	} {
		if !store.ValidID(other) {
			t.Fatalf("%s: invalid ID %s", name, other)
		}
		if previous, ok := seen[other]; ok {
			t.Fatalf("%s collides with %s", name, previous)
		}
		seen[other] = name
	}
}

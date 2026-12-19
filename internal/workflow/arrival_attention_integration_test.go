//go:build integration

package workflow

import (
	"strings"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
)

func arrivalAttention(t *testing.T, f *fixture, scope store.Scope, horizon time.Duration) store.AttentionSection {
	t.Helper()
	a, err := f.s.Custody.DB.Attention(f.ctx, scope, horizon)
	if err != nil || len(a.Sections) != 11 {
		t.Fatalf("attention: %+v %v", a, err)
	}
	if s := a.Sections[6]; s.Kind == "arrival_missing" {
		return s
	}
	t.Fatalf("arrival_missing is not the seventh section: %+v", a.Sections)
	return store.AttentionSection{}
}

// A calendar promises a partner file by a cutoff. Attention must show the
// promise going late, the cutoff passing while no worker records it (a
// stopped worker looks exactly like this), and the recorded "missing"
// outcome, with the instants the database fixed, and only to accounts that
// may read arrivals.
func TestAttentionFollowsAScheduledArrivalFromLateToMissing(t *testing.T) {
	f, x, due := scheduledCollectionFixture(t)
	x.Arrival = &ScheduleArrivalSelection{LateAfter: 2, Deadline: 4, Poll: 1}
	// A 147-byte name: the label must stay within the 128-byte display hint.
	x.Name = "Expected remote settlement " + strings.Repeat("é", 60)
	label := "Expected remote settlement éééé…"
	if s := arrivalAttention(t, f, f.scope, 2*time.Hour); !s.Visible || len(s.Items) != 0 {
		t.Fatalf("empty workspace listed arrivals: %+v", s)
	}
	schedule := saveSchedule(t, f, x, "", 0, "arrival-attention")
	waitSchedule(t, f, due)
	_, tick := tickSchedule(t, f, schedule, "arrival-attention-due")
	if len(tick.Occurrences) != 1 {
		t.Fatalf("tick: %+v", tick)
	}
	id := tick.Occurrences[0].ID
	status, err := f.s.ScheduleArrivalStatus(f.ctx, f.scope, id)
	if err != nil || status.Arrival.State != "waiting" {
		t.Fatal(status, err)
	}
	lateAt, cutoff := due.Add(2*time.Second), due.Add(4*time.Second)
	var early bool
	if err = f.admin.QueryRow(f.ctx, `SELECT clock_timestamp()<$1`, lateAt).Scan(&early); err != nil {
		t.Fatal(err)
	}
	if s := arrivalAttention(t, f, f.scope, 2*time.Hour); early && len(s.Items) != 0 {
		t.Fatalf("an on-time waiting arrival was listed: %+v", s)
	}

	waitSchedule(t, f, lateAt)
	s := arrivalAttention(t, f, f.scope, 2*time.Hour)
	if len(s.Items) != 1 || s.Items[0].ResourceID != id || s.Items[0].Label != label || s.Items[0].Detail != "late after 0 probe(s)" || !s.Items[0].At.Equal(lateAt) {
		t.Fatalf("late arrival: %+v", s)
	}

	waitSchedule(t, f, cutoff)
	s = arrivalAttention(t, f, f.scope, 2*time.Hour)
	if len(s.Items) != 1 || s.Items[0].Detail != "missed_deadline after 0 probe(s)" || !s.Items[0].At.Equal(cutoff) {
		t.Fatalf("unrecorded cutoff: %+v", s)
	}
	if v, err := f.s.ScheduleArrivalStatus(f.ctx, f.scope, id); err != nil || v.Arrival.State != "waiting" {
		t.Fatalf("fixture premise: an unrecorded cutoff still reads waiting, got %+v %v", v, err)
	}

	if _, err = f.s.ProbeScheduleArrival(f.ctx, f.scope, id, "arrival-attention-settle", CollectionWorkRequest{Hash: status.Arrival.Hash}); err != nil {
		t.Fatal(err)
	}
	s = arrivalAttention(t, f, f.scope, time.Hour)
	if len(s.Items) != 1 || s.Items[0].ResourceID != id || s.Items[0].Detail != "missing after 0 probe(s)" || !s.Items[0].At.Equal(cutoff) {
		t.Fatalf("recorded missing: %+v", s)
	}

	// An account without workflow authority sees the section hidden, and
	// another workflow account never sees this account's arrivals.
	for _, permissions := range [][]string{{"read", "list"}, {"workflow_execute"}} {
		account := store.AccountCommand{Operation: "create", ID: secure.NewID(), CredentialHash: secure.Digest([]byte(permissions[0] + "-arrival-attention")), Policy: &store.AccountPolicy{Label: "Arrival observer", Root: "/", Permissions: permissions}}
		if _, err = f.s.Custody.DB.ChangeAccount(f.ctx, f.scope, "arrival-attention-"+permissions[0], account); err != nil {
			t.Fatal(err)
		}
		other := store.Scope{Tenant: f.scope.Tenant, Partner: f.scope.Partner, TokenHash: account.CredentialHash}
		got := arrivalAttention(t, f, other, time.Hour)
		if want := permissions[0] == "workflow_execute"; got.Visible != want || len(got.Items) != 0 || got.Truncated {
			t.Fatalf("%v saw %+v", permissions, got)
		}
	}
}

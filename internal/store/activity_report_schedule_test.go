package store

import (
	"errors"
	"testing"
	"time"
)

func TestActivityReportSchedulePinsDueAndSkipsOnlyExpiredWindows(t *testing.T) {
	input := ActivityReportScheduleInput{RequestKey: "morning-1", DefinitionID: "11111111-1111-4111-8111-111111111111",
		FirstDue: "2026-12-01T09:00:00Z", EverySeconds: 3600, GraceSeconds: 300}
	if _, err := NormalizeActivityReportSchedule(input); err != nil {
		t.Fatal(err)
	}
	due := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		now, next string
		missed    int64
		run       bool
	}{
		{"2026-12-01T08:59:59Z", "2026-12-01T09:00:00Z", 0, false},
		{"2026-12-01T09:05:00Z", "2026-12-01T09:00:00Z", 0, true},
		{"2026-12-01T09:05:01Z", "2026-12-01T10:00:00Z", 1, false},
		{"2026-12-01T10:00:00Z", "2026-12-01T10:00:00Z", 1, false},
		{"2026-12-01T10:04:59Z", "2026-12-01T10:00:00Z", 1, false},
		{"2026-12-01T10:05:01Z", "2026-12-01T11:00:00Z", 2, false},
	} {
		now, _ := time.Parse(time.RFC3339, c.now)
		next, missed, run, err := ActivityReportScheduleDue(input, due, now)
		if err != nil || next.Format(time.RFC3339) != c.next || missed != c.missed || run != c.run {
			t.Fatalf("now=%s next=%s missed=%d run=%t err=%v", c.now, next, missed, run, err)
		}
	}
	for _, bad := range []ActivityReportScheduleInput{
		{RequestKey: "x", DefinitionID: input.DefinitionID, FirstDue: input.FirstDue, EverySeconds: 59, GraceSeconds: 1},
		{RequestKey: "x", DefinitionID: input.DefinitionID, FirstDue: input.FirstDue, EverySeconds: 60, GraceSeconds: 60},
		{RequestKey: "x", DefinitionID: input.DefinitionID, FirstDue: "2026-12-01T14:30:00+05:30", EverySeconds: 3600, GraceSeconds: 300},
		{RequestKey: "x", DefinitionID: "wrong", FirstDue: input.FirstDue, EverySeconds: 3600, GraceSeconds: 300},
	} {
		if _, err := NormalizeActivityReportSchedule(bad); !errors.Is(err, ErrExchangeInput) {
			t.Fatalf("invalid schedule accepted: %+v %v", bad, err)
		}
	}
	next, missed, run, err := ActivityReportScheduleDue(input, due, time.Date(2036, 12, 1, 10, 5, 0, 1, time.UTC))
	if err != nil || run || missed <= 0 || next.Before(time.Date(2036, 12, 1, 10, 0, 0, 0, time.UTC)) {
		t.Fatalf("long outage overflowed or accepted an expired window: %s %d %t %v", next, missed, run, err)
	}
}

package store

import (
	"errors"
	"testing"
)

func TestActivityReportRequiresBoundedExactSelectors(t *testing.T) {
	good := `{"from":"2026-11-01T00:00:00Z","until":"2026-11-02T00:00:00Z","kinds":["FileAccepted","DeliveryTransitioned"]}`
	if _, err := DecodeActivityReport([]byte(good)); err != nil {
		t.Fatal(err)
	}
	for _, body := range []string{
		`null`, `{}`, `{"from":"2026-11-01T00:00:00Z","until":"2026-11-02T00:00:00Z"}`,
		`{"from":"2026-11-02T00:00:00Z","until":"2026-11-01T00:00:00Z","kinds":["FileAccepted"]}`,
		`{"from":"2026-11-01T00:00:00Z","until":"2027-01-01T00:00:00Z","kinds":["FileAccepted"]}`,
		`{"from":"2026-11-01T00:00:00Z","until":"2026-11-02T00:00:00Z","kinds":["FileAccepted"],"include_payload":true}`,
		`{"from":"2026-11-01T00:00:00Z","until":"2026-11-02T00:00:00Z","kinds":["FileAccepted"],"KINDS":["Other"]}`,
		`{"from":"2026-11-01T00:00:00Z","until":"2026-11-02T00:00:00Z","kinds":["FileAccepted"],"actor_id":"wrong"}`,
	} {
		if _, err := DecodeActivityReport([]byte(body)); !errors.Is(err, ErrExchangeInput) {
			t.Fatalf("unbounded or ambiguous report selector accepted: %s: %v", body, err)
		}
	}
}

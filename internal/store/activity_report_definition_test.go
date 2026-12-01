package store

import (
	"errors"
	"testing"
	"time"
)

func TestActivityReportDefinitionValidationAndFixedWindow(t *testing.T) {
	input := []byte(`{"request_key":"morning-1","name":"Morning exchange","window_seconds":86400,"kinds":["FileAccepted","DeliveryTransitioned","FileAccepted"]}`)
	d, err := DecodeActivityReportDefinition(input)
	if err != nil || len(d.Kinds) != 2 || d.Kinds[0] != "DeliveryTransitioned" {
		t.Fatalf("expected normalized reusable selectors: %+v %v", d, err)
	}
	due := time.Date(2026, 12, 1, 9, 30, 0, 0, time.FixedZone("test", 5*3600+1800))
	r, err := d.At(due)
	if err != nil || r.From != "2026-11-30T04:00:00Z" || r.Until != "2026-12-01T04:00:00Z" || len(r.Kinds) != 2 {
		t.Fatalf("due time did not freeze a UTC half-open report window: %+v %v", r, err)
	}
	r, err = d.At(due.Add(123456789 * time.Nanosecond))
	if err != nil || r.Until != "2026-12-01T04:00:00.123456Z" {
		t.Fatalf("sub-microsecond due time did not pin PostgreSQL precision: %+v %v", r, err)
	}
	for _, wire := range []string{
		`null`, `{}`, `{"request_key":"x","name":"ok","window_seconds":2678401,"kinds":["FileAccepted"]}`,
		`{"request_key":"x","name":"ok","window_seconds":0,"kinds":["FileAccepted"]}`,
		`{"request_key":"x","name":"ok","window_seconds":1,"kinds":["FileAccepted"],"from":"2026-01-01T00:00:00Z"}`,
		`{"request_key":"x","name":"ok","window_seconds":1,"kinds":["FileAccepted"],"include_payload":true}`,
		`{"request_key":"x","name":"ok","window_seconds":1,"kinds":["FileAccepted"],"KINDS":["Other"]}`,
	} {
		if _, err := DecodeActivityReportDefinition([]byte(wire)); !errors.Is(err, ErrExchangeInput) {
			t.Fatalf("invalid saved report accepted: %s: %v", wire, err)
		}
	}
}

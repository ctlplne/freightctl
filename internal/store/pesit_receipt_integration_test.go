//go:build integration

package store

import (
	"encoding/json"
	"strings"
	"testing"
)

// TestPeSITReceiptMayRecordThePartnerCertificateExpiry proves migration
// 162's PeSIT validator: an otherwise exact confirmed-transfer receipt may
// carry receiver_certificate_not_after as a UTC time to the second and
// nothing else in that field, and still validates without it.
func TestPeSITReceiptMayRecordThePartnerCertificateExpiry(t *testing.T) {
	f := newBrowserFixture(t)
	sum := strings.Repeat("d", 64)
	definition, _ := json.Marshal(map[string]any{
		"pesit": map[string]any{"destination": map[string]any{"server_name": "pesit.partner.test"}, "requester_id": "FREIGHTCTL", "server_id": "PARTNER",
			"file_name": "in/ledger.bin", "transfer_id": 4242, "created": "261217140410"},
		"source": map[string]any{"sha256": sum, "size_bytes": 3145728}})
	receipt := func(extra map[string]any) bool {
		t.Helper()
		o := map[string]any{"code": "pesit_trans_end_confirmed", "protocol": "pesit", "server_name": "pesit.partner.test", "requester_id": "FREIGHTCTL",
			"server_id": "PARTNER", "file_name": "in/ledger.bin", "transfer_id": 4242, "created": "261217140410", "size_bytes": 3145728, "sha256": sum,
			"records": 769, "sync_points": 48, "resent": false, "resumed_at_checkpoint": 0, "reconciled": false, "business_acceptance": "unknown"}
		for k, v := range extra {
			o[k] = v
		}
		b, _ := json.Marshal(o)
		var ok bool
		if err := f.db.Pool.QueryRow(f.ctx, `SELECT freightctl_pesit_receipt($1::jsonb,$2::jsonb)`, string(definition), string(b)).Scan(&ok); err != nil {
			t.Fatal(err)
		}
		return ok
	}
	if !receipt(nil) || !receipt(map[string]any{"receiver_certificate_not_after": "2027-03-01T12:00:00Z"}) ||
		!receipt(map[string]any{"receiver_certificate_not_after": "2027-03-01T12:00:00Z", "resent": true, "reconciled": true, "resumed_at_checkpoint": 12}) {
		t.Fatal("an exact receipt, with or without the partner certificate's expiry, was refused")
	}
	for name, extra := range map[string]map[string]any{
		"malformed expiry":  {"receiver_certificate_not_after": "soon"},
		"fractional expiry": {"receiver_certificate_not_after": "2027-03-01T12:00:00.5Z"},
		"offset expiry":     {"receiver_certificate_not_after": "2027-03-01T13:00:00+01:00"},
		"numeric expiry":    {"receiver_certificate_not_after": 1798804800},
		"another field":     {"receiver_certificate": "x"},
		"business accepted": {"business_acceptance": "accepted"},
	} {
		if receipt(extra) {
			t.Error("receipt admitted:", name)
		}
	}
}

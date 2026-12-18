//go:build integration

package store

import (
	"encoding/json"
	"strings"
	"testing"

	secure "github.com/ctlplne/freightctl/internal/crypto"
)

// TestJetStreamReceiptMayRecordTheServerCertificateExpiry proves migration
// 161's validator: an otherwise exact JetStream stream receipt may carry
// receiver_certificate_not_after as a UTC time to the second and nothing
// else in that field, and still validates without it.
func TestJetStreamReceiptMayRecordTheServerCertificateExpiry(t *testing.T) {
	f := newBrowserFixture(t)
	sum := strings.Repeat("d", 64)
	delivery := secure.NewID()
	definition, _ := json.Marshal(map[string]any{"jetstream": map[string]any{"stream": "FILES", "subject": "files.acme.invoices"},
		"source": map[string]any{"sha256": sum, "size_bytes": 12}})
	receipt := func(extra map[string]any) bool {
		t.Helper()
		o := map[string]any{"code": "jetstream_stream_receipt_observed", "protocol": "nats-jetstream", "stream": "FILES", "subject": "files.acme.invoices." + delivery,
			"message_id": delivery, "sequence": 7, "size_bytes": 12, "sha256": sum, "readback_matched": true, "publish_acknowledged": true,
			"duplicate_acknowledged": false, "reconciled": false, "business_acceptance": "unknown", "consumer_processing": "unknown"}
		for k, v := range extra {
			o[k] = v
		}
		b, _ := json.Marshal(o)
		var ok bool
		if err := f.db.Pool.QueryRow(f.ctx, `SELECT freightctl_jetstream_receipt($1::jsonb,$2::uuid,$3::jsonb)`, string(definition), delivery, string(b)).Scan(&ok); err != nil {
			t.Fatal(err)
		}
		return ok
	}
	if !receipt(nil) || !receipt(map[string]any{"receiver_certificate_not_after": "2027-03-01T12:00:00Z"}) {
		t.Fatal("an exact receipt, with or without the server certificate's expiry, was refused")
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

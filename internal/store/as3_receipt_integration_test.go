//go:build integration

package store

import (
	"encoding/json"
	"strings"
	"testing"

	secure "github.com/ctlplne/freightctl/internal/crypto"
)

// TestAS3ReceiptMayRecordThePartnerCertificateExpiry proves migration 164's
// validator: an otherwise exact AS3 signed-receipt observation may carry
// receiver_certificate_not_after as a UTC time to the second and nothing
// else in that field, and still validates without it.
func TestAS3ReceiptMayRecordThePartnerCertificateExpiry(t *testing.T) {
	f := newBrowserFixture(t)
	sum, entity, signer := strings.Repeat("1", 64), strings.Repeat("f", 64), strings.Repeat("e", 64)
	delivery := secure.NewID()
	message := "<" + delivery + "@freightctl.as3>"
	definition, _ := json.Marshal(map[string]any{
		"as3":    map[string]any{"directory": "/inbox", "partner_route": "acme-edi", "signed_entity_sha256": entity, "receipt_signer_certificate_sha256": signer},
		"source": map[string]any{"sha256": sum, "size_bytes": 10}})
	var receiptPath string
	if err := f.db.Pool.QueryRow(f.ctx, `SELECT freightctl_as3_receipt_path($1::jsonb->'as3',$2)`, string(definition), message).Scan(&receiptPath); err != nil {
		t.Fatal(err)
	}
	valid := func(extra map[string]any) bool {
		t.Helper()
		o := map[string]any{"code": "as3_signed_mdn_observed", "protocol": "as3-ftps", "message_id": message, "size_bytes": 10, "sha256": sum,
			"signed_entity_sha256": entity, "receipt_path": receiptPath, "mdn_capture_sha256": strings.Repeat("4", 64),
			"mdn": map[string]any{"profile": "as2-signed-disposition-sha256-v1", "disposition": "processed", "original_message_id_sha256": secure.Digest([]byte(message)),
				"content_mic_sha256": entity, "content_mic_status": "matched", "signer_certificate_sha256": signer, "signed_report_sha256": strings.Repeat("2", 64),
				"signature_sha256": strings.Repeat("3", 64), "receiver_durability": "unknown", "business_acceptance": "unknown"}}
		for k, v := range extra {
			o[k] = v
		}
		b, _ := json.Marshal(o)
		var ok bool
		if err := f.db.Pool.QueryRow(f.ctx, `SELECT freightctl_as3_receipt($1::jsonb,$2::uuid,$3::jsonb)`, string(definition), delivery, string(b)).Scan(&ok); err != nil {
			t.Fatal(err)
		}
		return ok
	}
	if !valid(nil) || !valid(map[string]any{"receiver_certificate_not_after": "2027-03-01T12:00:00Z"}) {
		t.Fatal("an exact AS3 receipt, with or without the partner certificate's expiry, was refused")
	}
	for name, extra := range map[string]map[string]any{
		"malformed expiry":  {"receiver_certificate_not_after": "soon"},
		"fractional expiry": {"receiver_certificate_not_after": "2027-03-01T12:00:00.5Z"},
		"offset expiry":     {"receiver_certificate_not_after": "2027-03-01T13:00:00+01:00"},
		"numeric expiry":    {"receiver_certificate_not_after": 1798804800},
		"another field":     {"receiver_certificate": "x"},
	} {
		if valid(extra) {
			t.Error("AS3 receipt admitted:", name)
		}
	}
}

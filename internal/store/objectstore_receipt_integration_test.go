//go:build integration

package store

import (
	"encoding/json"
	"strings"
	"testing"

	secure "github.com/ctlplne/freightctl/internal/crypto"
)

// TestObjectStoreReceiptsMayRecordTheEndpointCertificateExpiry proves
// migration 163's and 166's validators: an otherwise exact S3, Azure Blob,
// Cloud Storage or OneDrive/SharePoint receipt may carry
// receiver_certificate_not_after as a UTC time to the second and nothing
// else in that field, and still validates without it. A Graph receipt
// reconciled by reading the item back may not carry it.
func TestObjectStoreReceiptsMayRecordTheEndpointCertificateExpiry(t *testing.T) {
	f := newBrowserFixture(t)
	sum := strings.Repeat("d", 64)
	delivery := secure.NewID()
	name := "invoices/" + delivery + "-invoices.csv"
	source := map[string]any{"sha256": sum, "size_bytes": 12}
	cases := []struct {
		function   string
		definition map[string]any
		receipt    map[string]any
	}{
		{"freightctl_s3_receipt",
			map[string]any{"filename": "invoices.csv", "source": source, "s3": map[string]any{"prefix": "invoices", "destination": map[string]any{"bucket": "files"}}},
			map[string]any{"code": "s3_object_integrity_observed", "protocol": "s3", "bucket": "files", "key": name, "etag": `"abc"`, "version_id": "",
				"size_bytes": 12, "sha256": sum, "parts": 1, "parts_reused": 0, "complete_acknowledged": true, "readback_matched": true, "reconciled": false,
				"business_acceptance": "unknown"}},
		{"freightctl_azure_blob_receipt",
			map[string]any{"filename": "invoices.csv", "source": source, "azure_blob": map[string]any{"prefix": "invoices", "destination": map[string]any{"account": "acme", "container": "files"}}},
			map[string]any{"code": "azure_blob_integrity_observed", "protocol": "azure-blob", "account": "acme", "container": "files", "blob": name, "etag": `"0x1"`,
				"version_id": "", "size_bytes": 12, "sha256": sum, "blocks": 1, "commit_acknowledged": true, "readback_matched": true, "reconciled": false,
				"business_acceptance": "unknown"}},
		{"freightctl_graph_drive_receipt",
			map[string]any{"filename": "invoices.csv", "source": source, "graph_drive": map[string]any{"folder": "invoices", "destination": map[string]any{"drive_id": "b!drive"}}},
			map[string]any{"code": "msgraph_drive_integrity_observed", "protocol": "msgraph-drive", "drive_id": "b!drive", "item_path": name, "item_id": "01ITEM", "etag": `"{1},1"`,
				"quickxor": strings.Repeat("A", 27) + "=", "size_bytes": 12, "sha256": sum, "chunks": 1, "commit_acknowledged": true, "readback_matched": true,
				"reconciled": false, "business_acceptance": "unknown"}},
		{"freightctl_gcs_receipt",
			map[string]any{"filename": "invoices.csv", "source": source, "gcs": map[string]any{"prefix": "invoices", "destination": map[string]any{"bucket": "files"}}},
			map[string]any{"code": "gcs_object_integrity_observed", "protocol": "gcs", "bucket": "files", "object": name, "generation": "1702900000000000",
				"size_bytes": 12, "sha256": sum, "chunks": 1, "finalize_acknowledged": true, "readback_matched": true, "reconciled": false,
				"business_acceptance": "unknown"}},
	}
	for _, c := range cases {
		valid := func(extra map[string]any) bool {
			t.Helper()
			o := map[string]any{}
			for k, v := range c.receipt {
				o[k] = v
			}
			for k, v := range extra {
				o[k] = v
			}
			d, _ := json.Marshal(c.definition)
			b, _ := json.Marshal(o)
			var ok bool
			if err := f.db.Pool.QueryRow(f.ctx, `SELECT `+c.function+`($1::jsonb,$2::uuid,$3::jsonb)`, string(d), delivery, string(b)).Scan(&ok); err != nil {
				t.Fatal(c.function, err)
			}
			return ok
		}
		if !valid(nil) || !valid(map[string]any{"receiver_certificate_not_after": "2027-03-01T12:00:00Z"}) {
			t.Fatalf("%s refused an exact receipt with or without the endpoint certificate's expiry", c.function)
		}
		for what, extra := range map[string]map[string]any{
			"malformed expiry":  {"receiver_certificate_not_after": "soon"},
			"fractional expiry": {"receiver_certificate_not_after": "2027-03-01T12:00:00.5Z"},
			"offset expiry":     {"receiver_certificate_not_after": "2027-03-01T13:00:00+01:00"},
			"numeric expiry":    {"receiver_certificate_not_after": 1798804800},
			"another field":     {"receiver_certificate": "x"},
			"business accepted": {"business_acceptance": "accepted"},
		} {
			if valid(extra) {
				t.Errorf("%s admitted %s", c.function, what)
			}
		}
		if c.function == "freightctl_graph_drive_receipt" {
			reconciled := map[string]any{"reconciled": true, "commit_acknowledged": false}
			if !valid(reconciled) {
				t.Fatal("a reconciled Graph receipt without an expiry was refused")
			}
			reconciled["receiver_certificate_not_after"] = "2027-03-01T12:00:00Z"
			if valid(reconciled) {
				t.Error("a reconciled Graph receipt recorded a certificate it saw on no upload")
			}
		}
	}
}

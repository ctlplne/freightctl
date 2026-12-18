package delivery

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
)

// An object store receipt carries the expiry of the endpoint certificate
// the upload saw only when there was one, normalized to UTC whole seconds.
// It survives the rebuild the portable receipt compares exactly, and a
// malformed stored value is refused rather than carried.
func TestObjectStoreReceiptsCarryTheEndpointCertificateExpiryTheUploadSaw(t *testing.T) {
	source := store.File{ID: secure.NewID(), Size: 12, SHA256: strings.Repeat("d", 64)}
	d := &store.Delivery{ID: secure.NewID()}
	notAfter := time.Date(2027, 3, 1, 13, 0, 0, 500, time.FixedZone("CET", 3600))
	s3 := &Definition{Schema: 8, Filename: "invoices.csv", Source: source, S3: s3Contract()}
	azure := &Definition{Schema: 9, Filename: "invoices.csv", Source: source, AzureBlob: azureBlobContract()}
	gcs := &Definition{Schema: 10, Filename: "invoices.csv", Source: source, GCS: gcsContract()}
	for name, c := range map[string]struct {
		receipt func(time.Time) json.RawMessage
		rebuild func(json.RawMessage) (json.RawMessage, error)
	}{
		"s3": {func(at time.Time) json.RawMessage {
			return s3Receipt(d, s3, s3Outcome{ETag: `"abc"`, Completed: true, NotAfter: at}, false)
		}, func(raw json.RawMessage) (json.RawMessage, error) {
			o, reconciled, err := historicalS3Outcome(raw)
			return s3Receipt(d, s3, o, reconciled), err
		}},
		"azure-blob": {func(at time.Time) json.RawMessage {
			return azureBlobReceipt(d, azure, azureBlobOutcome{ETag: `"0x1"`, Committed: true, NotAfter: at}, false)
		}, func(raw json.RawMessage) (json.RawMessage, error) {
			o, reconciled, err := historicalAzureBlobOutcome(raw)
			return azureBlobReceipt(d, azure, o, reconciled), err
		}},
		"gcs": {func(at time.Time) json.RawMessage {
			return gcsReceipt(d, gcs, gcsOutcome{Generation: "1702900000000000", Finalized: true, NotAfter: at}, false)
		}, func(raw json.RawMessage) (json.RawMessage, error) {
			o, reconciled, err := historicalGCSOutcome(raw)
			return gcsReceipt(d, gcs, o, reconciled), err
		}},
	} {
		var fields map[string]any
		if _ = json.Unmarshal(c.receipt(time.Time{}), &fields); fields["receiver_certificate_not_after"] != nil {
			t.Fatalf("%s receipt without a seen certificate named an expiry: %v", name, fields)
		}
		stored := c.receipt(notAfter)
		fields = nil
		if _ = json.Unmarshal(stored, &fields); fields["receiver_certificate_not_after"] != "2027-03-01T12:00:00Z" {
			t.Fatalf("%s receipt: %s", name, stored)
		}
		if again, err := c.rebuild(stored); err != nil || string(again) != string(stored) {
			t.Fatalf("%s receipt does not round trip: %s %v", name, again, err)
		}
		if _, err := c.rebuild(json.RawMessage(strings.Replace(string(stored), "2027-03-01T12:00:00Z", "2027-03-01T12:00:00.5Z", 1))); err == nil {
			t.Fatalf("%s: a malformed stored expiry was carried", name)
		}
	}
}

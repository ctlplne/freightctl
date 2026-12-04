package delivery

import (
	"encoding/json"
	"strings"
	"testing"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
)

func gcsContract() *GCSDefinition {
	return &GCSDefinition{Destination: secure.GCSDestination{Address: "127.0.0.1:4443", ServerName: "storage.googleapis.com", CAFile: "/private/gcs-ca.pem", CASHA256: strings.Repeat("a", 64),
		Bucket: "partner-inbound", ServiceAccount: "freightctl-sender@partner-project.iam.gserviceaccount.com", KeyFile: "/private/gcs-key.json", KeySHA256: strings.Repeat("b", 64)},
		Prefix: "acme/invoices", ReceiverContract: store.GCSReceiverContract{Schema: 1, DocumentSHA256: strings.Repeat("c", 64), Visibility: "resumable-finalize",
			Overwrite: "if-generation-match-0", Duplicates: "object-names-delivery-id", Receipt: "generation-and-full-readback"}}
}

func TestGCSDefinitionRefusesLoosePrefixesWeakerContractsAndUnpinnedTrust(t *testing.T) {
	if !gcsContract().Valid() {
		t.Fatal("the exact profile was refused")
	}
	for name, change := range map[string]func(*GCSDefinition){
		"empty prefix":       func(g *GCSDefinition) { g.Prefix = "" },
		"leading slash":      func(g *GCSDefinition) { g.Prefix = "/acme" },
		"parent segment":     func(g *GCSDefinition) { g.Prefix = "acme/../other" },
		"wildcard":           func(g *GCSDefinition) { g.Prefix = "acme/*" },
		"long prefix":        func(g *GCSDefinition) { g.Prefix = strings.Repeat("a/", 256) + "a" },
		"host name address":  func(g *GCSDefinition) { g.Destination.Address = "storage.googleapis.com:443" },
		"user account":       func(g *GCSDefinition) { g.Destination.ServiceAccount = "someone@example.com" },
		"unpinned key":       func(g *GCSDefinition) { g.Destination.KeySHA256 = "" },
		"relative key":       func(g *GCSDefinition) { g.Destination.KeyFile = "gcs-key.json" },
		"bucket case":        func(g *GCSDefinition) { g.Destination.Bucket = "Partner" },
		"visible upload":     func(g *GCSDefinition) { g.ReceiverContract.Visibility = "simple-upload" },
		"overwrite allowed":  func(g *GCSDefinition) { g.ReceiverContract.Overwrite = "replace" },
		"no dedup promise":   func(g *GCSDefinition) { g.ReceiverContract.Duplicates = "blob-names-delivery-id" },
		"md5-only receipt":   func(g *GCSDefinition) { g.ReceiverContract.Receipt = "md5" },
		"contract version 2": func(g *GCSDefinition) { g.ReceiverContract.Schema = 2 },
	} {
		g := gcsContract()
		change(g)
		if g.Valid() {
			t.Fatal("admitted:", name)
		}
	}
	var missing *GCSDefinition
	if missing.Valid() {
		t.Fatal("a missing definition was valid")
	}
}

func TestGCSRequestCannotCarryAnotherProtocolsAuthority(t *testing.T) {
	if _, _, err := requestDestination(Request{Filename: "invoices.csv", GCS: gcsContract()}); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*Request){
		"directory": func(r *Request) { r.Directory = "/inbox" },
		"ssh":       func(r *Request) { r.Address = "127.0.0.1:22" },
		"dav":       func(r *Request) { r.DAV = &DAVDefinition{} },
		"s3":        func(r *Request) { r.S3 = s3Contract() },
		"azure":     func(r *Request) { r.AzureBlob = azureBlobContract() },
		"jetstream": func(r *Request) { r.JetStream = jetstreamContract() },
		"as3":       func(r *Request) { r.AS3 = &AS3Definition{} },
		"filename":  func(r *Request) { r.Filename = "../x" },
	} {
		r := Request{Filename: "invoices.csv", GCS: gcsContract()}
		change(&r)
		if _, _, err := requestDestination(r); err == nil {
			t.Fatal("admitted:", name)
		}
	}
	schema10 := &Definition{Schema: 10, Filename: "invoices.csv", GCS: gcsContract()}
	if !validProtocolDefinition(schema10) {
		t.Fatal("schema10 refused")
	}
	for name, d := range map[string]*Definition{
		"other schema": {Schema: 9, Filename: "invoices.csv", GCS: gcsContract()},
		"mixed azure":  {Schema: 10, Filename: "invoices.csv", GCS: gcsContract(), AzureBlob: azureBlobContract()},
		"azure schema": {Schema: 9, Filename: "invoices.csv", AzureBlob: azureBlobContract(), GCS: gcsContract()},
		"mixed s3":     {Schema: 10, Filename: "invoices.csv", GCS: gcsContract(), S3: s3Contract()},
		"directory":    {Schema: 10, Filename: "invoices.csv", Directory: "/inbox", GCS: gcsContract()},
		"encryption":   {Schema: 10, Filename: "invoices.csv", GCS: gcsContract(), Encryption: &store.EncryptionPolicy{}},
	} {
		if validProtocolDefinition(d) {
			t.Fatal("admitted:", name)
		}
	}
}

func TestGCSReceiptNeverClaimsWhatReconciliationCannotSee(t *testing.T) {
	d := &store.Delivery{ID: "4b0a8c55-0000-4000-8000-000000000001"}
	spec := &Definition{Filename: "invoices.csv", Source: store.File{Size: 20 << 20, SHA256: strings.Repeat("d", 64)}, GCS: gcsContract()}
	if gcsObjectName(d, spec) != "acme/invoices/"+d.ID+"-invoices.csv" || gcsChunks(20<<20) != 3 || gcsChunks(0) != 1 || gcsChunks(8<<20) != 1 || gcsChunks(8<<20+1) != 2 {
		t.Fatal("name or chunk count")
	}
	var got map[string]any
	_ = json.Unmarshal(gcsReceipt(d, spec, gcsOutcome{Generation: "17", Finalized: true}, true), &got)
	if got["finalize_acknowledged"] != false || got["reconciled"] != true || got["business_acceptance"] != "unknown" || got["chunks"] != float64(3) || got["bucket"] != "partner-inbound" {
		t.Fatal(got)
	}
	outcome, reconciled, err := historicalGCSOutcome(gcsReceipt(d, spec, gcsOutcome{Generation: "17", Finalized: true}, false))
	if err != nil || reconciled || outcome != (gcsOutcome{Generation: "17", Finalized: true}) {
		t.Fatal(outcome, err)
	}
}

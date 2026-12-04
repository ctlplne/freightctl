package delivery

import (
	"encoding/json"
	"strings"
	"testing"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
)

func azureBlobContract() *AzureBlobDefinition {
	return &AzureBlobDefinition{Destination: secure.AzureBlobDestination{Address: "127.0.0.1:10000", ServerName: "acct.blob.core.windows.net", CAFile: "/private/azure-ca.pem", CASHA256: strings.Repeat("a", 64),
		Account: "acct", Container: "partner-inbound", SASFile: "/private/blob.sas", SASSHA256: strings.Repeat("b", 64)},
		Prefix: "acme/invoices", ReceiverContract: store.AzureBlobReceiverContract{Schema: 1, DocumentSHA256: strings.Repeat("c", 64), Visibility: "put-block-list",
			Overwrite: "if-none-match", Duplicates: "blob-names-delivery-id", Receipt: "metadata-and-full-readback"}}
}

func TestAzureBlobDefinitionRefusesLoosePrefixesWeakerContractsAndUnpinnedTrust(t *testing.T) {
	if !azureBlobContract().Valid() {
		t.Fatal("the exact profile was refused")
	}
	for name, change := range map[string]func(*AzureBlobDefinition){
		"empty prefix":       func(a *AzureBlobDefinition) { a.Prefix = "" },
		"leading slash":      func(a *AzureBlobDefinition) { a.Prefix = "/acme" },
		"parent segment":     func(a *AzureBlobDefinition) { a.Prefix = "acme/../other" },
		"wildcard":           func(a *AzureBlobDefinition) { a.Prefix = "acme/*" },
		"long prefix":        func(a *AzureBlobDefinition) { a.Prefix = strings.Repeat("a/", 256) + "a" },
		"host name address":  func(a *AzureBlobDefinition) { a.Destination.Address = "acct.blob.core.windows.net:443" },
		"other account host": func(a *AzureBlobDefinition) { a.Destination.ServerName = "other.blob.core.windows.net" },
		"unpinned SAS":       func(a *AzureBlobDefinition) { a.Destination.SASSHA256 = "" },
		"relative SAS":       func(a *AzureBlobDefinition) { a.Destination.SASFile = "blob.sas" },
		"container case":     func(a *AzureBlobDefinition) { a.Destination.Container = "Partner" },
		"visible staging":    func(a *AzureBlobDefinition) { a.ReceiverContract.Visibility = "put-blob" },
		"overwrite allowed":  func(a *AzureBlobDefinition) { a.ReceiverContract.Overwrite = "replace" },
		"no dedup promise":   func(a *AzureBlobDefinition) { a.ReceiverContract.Duplicates = "key-names-delivery-id" },
		"etag-only receipt":  func(a *AzureBlobDefinition) { a.ReceiverContract.Receipt = "etag" },
		"contract version 2": func(a *AzureBlobDefinition) { a.ReceiverContract.Schema = 2 },
	} {
		a := azureBlobContract()
		change(a)
		if a.Valid() {
			t.Fatal("admitted:", name)
		}
	}
	var missing *AzureBlobDefinition
	if missing.Valid() {
		t.Fatal("a missing definition was valid")
	}
}

func TestAzureBlobRequestCannotCarryAnotherProtocolsAuthority(t *testing.T) {
	if _, _, err := requestDestination(Request{Filename: "invoices.csv", AzureBlob: azureBlobContract()}); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*Request){
		"directory": func(r *Request) { r.Directory = "/inbox" },
		"ssh":       func(r *Request) { r.Address = "127.0.0.1:22" },
		"dav":       func(r *Request) { r.DAV = &DAVDefinition{} },
		"s3":        func(r *Request) { r.S3 = s3Contract() },
		"jetstream": func(r *Request) { r.JetStream = jetstreamContract() },
		"as3":       func(r *Request) { r.AS3 = &AS3Definition{} },
		"filename":  func(r *Request) { r.Filename = "../x" },
	} {
		r := Request{Filename: "invoices.csv", AzureBlob: azureBlobContract()}
		change(&r)
		if _, _, err := requestDestination(r); err == nil {
			t.Fatal("admitted:", name)
		}
	}
	// An S3 request cannot smuggle an Azure Blob block either.
	if _, _, err := requestDestination(Request{Filename: "invoices.csv", S3: s3Contract(), AzureBlob: azureBlobContract()}); err == nil {
		t.Fatal("admitted S3 with Azure Blob")
	}
	schema9 := &Definition{Schema: 9, Filename: "invoices.csv", AzureBlob: azureBlobContract()}
	if !validProtocolDefinition(schema9) {
		t.Fatal("schema9 refused")
	}
	for name, d := range map[string]*Definition{
		"other schema": {Schema: 8, Filename: "invoices.csv", AzureBlob: azureBlobContract()},
		"mixed s3":     {Schema: 9, Filename: "invoices.csv", AzureBlob: azureBlobContract(), S3: s3Contract()},
		"s3 schema":    {Schema: 8, Filename: "invoices.csv", S3: s3Contract(), AzureBlob: azureBlobContract()},
		"directory":    {Schema: 9, Filename: "invoices.csv", Directory: "/inbox", AzureBlob: azureBlobContract()},
		"encryption":   {Schema: 9, Filename: "invoices.csv", AzureBlob: azureBlobContract(), Encryption: &store.EncryptionPolicy{}},
	} {
		if validProtocolDefinition(d) {
			t.Fatal("admitted:", name)
		}
	}
}

func TestAzureBlobReceiptNeverClaimsWhatReconciliationCannotSee(t *testing.T) {
	d := &store.Delivery{ID: "4b0a8c55-0000-4000-8000-000000000001"}
	spec := &Definition{Filename: "invoices.csv", Source: store.File{Size: 20 << 20, SHA256: strings.Repeat("d", 64)}, AzureBlob: azureBlobContract()}
	if azureBlobName(d, spec) != "acme/invoices/"+d.ID+"-invoices.csv" || azureBlocks(20<<20) != 3 || azureBlocks(0) != 0 || azureBlocks(8<<20) != 1 {
		t.Fatal("name or block count")
	}
	var got map[string]any
	_ = json.Unmarshal(azureBlobReceipt(d, spec, azureBlobOutcome{ETag: `"0x8D"`, Committed: true}, true), &got)
	if got["commit_acknowledged"] != false || got["reconciled"] != true || got["business_acceptance"] != "unknown" || got["blocks"] != float64(3) || got["account"] != "acct" {
		t.Fatal(got)
	}
	outcome, reconciled, err := historicalAzureBlobOutcome(azureBlobReceipt(d, spec, azureBlobOutcome{ETag: `"0x8D"`, VersionID: "v1", Committed: true}, false))
	if err != nil || reconciled || outcome != (azureBlobOutcome{ETag: `"0x8D"`, VersionID: "v1", Committed: true}) {
		t.Fatal(outcome, err)
	}
}

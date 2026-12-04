package delivery

import (
	"encoding/json"
	"strings"
	"testing"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
)

func s3Contract() *S3Definition {
	return &S3Definition{Destination: secure.S3Destination{Address: "127.0.0.1:9000", ServerName: "s3.freightctl.test", CAFile: "/private/s3-ca.pem", CASHA256: strings.Repeat("a", 64),
		Region: "us-east-1", Bucket: "partner-inbound", AccessKeyID: "freightctl-sender", SecretFile: "/private/s3.secret", SecretSHA256: strings.Repeat("b", 64)},
		Prefix: "acme/invoices", ReceiverContract: store.S3ReceiverContract{Schema: 1, DocumentSHA256: strings.Repeat("c", 64), Visibility: "complete-multipart-upload",
			Overwrite: "if-none-match", Duplicates: "key-names-delivery-id", Receipt: "metadata-and-full-readback"}}
}

func TestS3DefinitionRefusesLoosePrefixesWeakerContractsAndUnpinnedTrust(t *testing.T) {
	if !s3Contract().Valid() {
		t.Fatal("the exact profile was refused")
	}
	for name, change := range map[string]func(*S3Definition){
		"empty prefix":       func(s *S3Definition) { s.Prefix = "" },
		"leading slash":      func(s *S3Definition) { s.Prefix = "/acme" },
		"trailing slash":     func(s *S3Definition) { s.Prefix = "acme/" },
		"parent segment":     func(s *S3Definition) { s.Prefix = "acme/../other" },
		"wildcard":           func(s *S3Definition) { s.Prefix = "acme/*" },
		"long prefix":        func(s *S3Definition) { s.Prefix = strings.Repeat("a/", 256) + "a" },
		"host name address":  func(s *S3Definition) { s.Destination.Address = "s3.example.com:443" },
		"unpinned CA":        func(s *S3Definition) { s.Destination.CASHA256 = "" },
		"relative secret":    func(s *S3Definition) { s.Destination.SecretFile = "s3.secret" },
		"bucket case":        func(s *S3Definition) { s.Destination.Bucket = "Partner" },
		"visible staging":    func(s *S3Definition) { s.ReceiverContract.Visibility = "put-object" },
		"overwrite allowed":  func(s *S3Definition) { s.ReceiverContract.Overwrite = "replace" },
		"no dedup promise":   func(s *S3Definition) { s.ReceiverContract.Duplicates = "none" },
		"etag-only receipt":  func(s *S3Definition) { s.ReceiverContract.Receipt = "etag" },
		"contract version 2": func(s *S3Definition) { s.ReceiverContract.Schema = 2 },
	} {
		s := s3Contract()
		change(s)
		if s.Valid() {
			t.Fatal("admitted:", name)
		}
	}
	var missing *S3Definition
	if missing.Valid() {
		t.Fatal("a missing definition was valid")
	}
}

func TestS3RequestCannotCarryAnotherProtocolsAuthority(t *testing.T) {
	if _, _, err := requestDestination(Request{Filename: "invoices.csv", S3: s3Contract()}); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*Request){
		"directory": func(r *Request) { r.Directory = "/inbox" },
		"ssh":       func(r *Request) { r.Address = "127.0.0.1:22" },
		"dav":       func(r *Request) { r.DAV = &DAVDefinition{} },
		"ftps":      func(r *Request) { r.FTPS = &FTPSDefinition{} },
		"jetstream": func(r *Request) { r.JetStream = jetstreamContract() },
		"as3":       func(r *Request) { r.AS3 = &AS3Definition{} },
		"filename":  func(r *Request) { r.Filename = "../x" },
	} {
		r := Request{Filename: "invoices.csv", S3: s3Contract()}
		change(&r)
		if _, _, err := requestDestination(r); err == nil {
			t.Fatal("admitted:", name)
		}
	}
	schema8 := &Definition{Schema: 8, Filename: "invoices.csv", S3: s3Contract()}
	if !validProtocolDefinition(schema8) {
		t.Fatal("schema8 refused")
	}
	for name, d := range map[string]*Definition{
		"other schema": {Schema: 5, Filename: "invoices.csv", S3: s3Contract()},
		"mixed":        {Schema: 8, Filename: "invoices.csv", S3: s3Contract(), JetStream: jetstreamContract()},
		"directory":    {Schema: 8, Filename: "invoices.csv", Directory: "/inbox", S3: s3Contract()},
		"encryption":   {Schema: 8, Filename: "invoices.csv", S3: s3Contract(), Encryption: &store.EncryptionPolicy{}},
	} {
		if validProtocolDefinition(d) {
			t.Fatal("admitted:", name)
		}
	}
}

func TestS3ReceiptNeverClaimsWhatReconciliationCannotSee(t *testing.T) {
	d := &store.Delivery{ID: "4b0a8c55-0000-4000-8000-000000000001"}
	spec := &Definition{Filename: "invoices.csv", Source: store.File{Size: 20 << 20, SHA256: strings.Repeat("d", 64)}, S3: s3Contract()}
	if s3Key(d, spec) != "acme/invoices/"+d.ID+"-invoices.csv" || s3Parts(20<<20) != 3 || s3Parts(0) != 1 || s3Parts(8<<20) != 1 {
		t.Fatal("key or part count")
	}
	var got map[string]any
	_ = json.Unmarshal(s3Receipt(d, spec, s3Outcome{ETag: `"x-3"`, Reused: 1, Completed: true}, true), &got)
	if got["complete_acknowledged"] != false || got["reconciled"] != true || got["business_acceptance"] != "unknown" || got["parts"] != float64(3) {
		t.Fatal(got)
	}
	outcome, reconciled, err := historicalS3Outcome(s3Receipt(d, spec, s3Outcome{ETag: `"x-3"`, VersionID: "v1", Reused: 2, Completed: true}, false))
	if err != nil || reconciled || outcome != (s3Outcome{ETag: `"x-3"`, VersionID: "v1", Reused: 2, Completed: true}) {
		t.Fatal(outcome, err)
	}
}

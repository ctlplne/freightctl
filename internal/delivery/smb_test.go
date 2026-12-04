package delivery

import (
	"encoding/json"
	"strings"
	"testing"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
)

func smbContract() *SMBDefinition {
	return &SMBDefinition{Destination: secure.SMBDestination{Address: "127.0.0.1:445", ServerName: "files.partner.test", Share: "inbound", Domain: "PARTNER", User: "freightctl-acme",
		PasswordFile: "/private/smb-password", PasswordSHA256: strings.Repeat("a", 64)},
		Folder: "acme/invoices", ReceiverContract: store.SMBReceiverContract{Schema: 1, DocumentSHA256: strings.Repeat("c", 64), Visibility: "hidden-partial-then-rename",
			Overwrite: "rename-no-replace", Duplicates: "file-names-delivery-id", Receipt: "full-readback"}}
}

func TestSMBDefinitionRefusesLooseFoldersWeakerContractsAndUnpinnedSecrets(t *testing.T) {
	if !smbContract().Valid() {
		t.Fatal("the exact profile was refused")
	}
	root := smbContract()
	root.Folder = ""
	if !root.Valid() {
		t.Fatal("the share root was refused")
	}
	for name, change := range map[string]func(*SMBDefinition){
		"leading slash":       func(s *SMBDefinition) { s.Folder = "/acme" },
		"parent segment":      func(s *SMBDefinition) { s.Folder = "acme/../other" },
		"backslash":           func(s *SMBDefinition) { s.Folder = `acme\other` },
		"device folder":       func(s *SMBDefinition) { s.Folder = "acme/aux" },
		"deep folder":         func(s *SMBDefinition) { s.Folder = strings.Repeat("a/", 16) + "a" },
		"host name address":   func(s *SMBDefinition) { s.Destination.Address = "files.partner.test:445" },
		"ipc share":           func(s *SMBDefinition) { s.Destination.Share = "IPC$" },
		"unpinned password":   func(s *SMBDefinition) { s.Destination.PasswordSHA256 = "" },
		"relative password":   func(s *SMBDefinition) { s.Destination.PasswordFile = "smb-password" },
		"address server name": func(s *SMBDefinition) { s.Destination.ServerName = "127.0.0.1" },
		"visible upload":      func(s *SMBDefinition) { s.ReceiverContract.Visibility = "direct-write" },
		"overwrite allowed":   func(s *SMBDefinition) { s.ReceiverContract.Overwrite = "replace" },
		"no dedup promise":    func(s *SMBDefinition) { s.ReceiverContract.Duplicates = "object-names-delivery-id" },
		"size-only receipt":   func(s *SMBDefinition) { s.ReceiverContract.Receipt = "size" },
		"contract version 2":  func(s *SMBDefinition) { s.ReceiverContract.Schema = 2 },
	} {
		s := smbContract()
		change(s)
		if s.Valid() {
			t.Fatal("admitted:", name)
		}
	}
	var missing *SMBDefinition
	if missing.Valid() {
		t.Fatal("a missing definition was valid")
	}
}

func TestSMBRequestCannotCarryAnotherProtocolsAuthority(t *testing.T) {
	if _, _, err := requestDestination(Request{Filename: "invoices.csv", SMB: smbContract()}); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*Request){
		"directory":   func(r *Request) { r.Directory = "/inbox" },
		"ssh":         func(r *Request) { r.Address = "127.0.0.1:22" },
		"ssh user":    func(r *Request) { r.User = "acme" },
		"dav":         func(r *Request) { r.DAV = &DAVDefinition{} },
		"s3":          func(r *Request) { r.S3 = s3Contract() },
		"azure":       func(r *Request) { r.AzureBlob = azureBlobContract() },
		"gcs":         func(r *Request) { r.GCS = gcsContract() },
		"jetstream":   func(r *Request) { r.JetStream = jetstreamContract() },
		"as3":         func(r *Request) { r.AS3 = &AS3Definition{} },
		"filename":    func(r *Request) { r.Filename = "../x" },
		"device name": func(r *Request) { r.Filename = "CON.csv" },
	} {
		r := Request{Filename: "invoices.csv", SMB: smbContract()}
		change(&r)
		if _, _, err := requestDestination(r); err == nil {
			t.Fatal("admitted:", name)
		}
	}
	// GCS requests must refuse an SMB authority too.
	if _, _, err := requestDestination(Request{Filename: "invoices.csv", GCS: gcsContract(), SMB: smbContract()}); err == nil {
		t.Fatal("GCS request carried SMB authority")
	}
	schema11 := &Definition{Schema: 11, Filename: "invoices.csv", SMB: smbContract()}
	if !validProtocolDefinition(schema11) {
		t.Fatal("schema11 refused")
	}
	for name, d := range map[string]*Definition{
		"other schema": {Schema: 10, Filename: "invoices.csv", SMB: smbContract()},
		"mixed gcs":    {Schema: 11, Filename: "invoices.csv", SMB: smbContract(), GCS: gcsContract()},
		"gcs schema":   {Schema: 10, Filename: "invoices.csv", GCS: gcsContract(), SMB: smbContract()},
		"mixed s3":     {Schema: 11, Filename: "invoices.csv", SMB: smbContract(), S3: s3Contract()},
		"directory":    {Schema: 11, Filename: "invoices.csv", Directory: "/inbox", SMB: smbContract()},
		"device name":  {Schema: 11, Filename: "nul.csv", SMB: smbContract()},
		"encryption":   {Schema: 11, Filename: "invoices.csv", SMB: smbContract(), Encryption: &store.EncryptionPolicy{}},
		"no smb":       {Schema: 11, Filename: "invoices.csv"},
	} {
		if validProtocolDefinition(d) {
			t.Fatal("admitted:", name)
		}
	}
}

func TestSMBReceiptNeverClaimsWhatReconciliationCannotSee(t *testing.T) {
	d := &store.Delivery{ID: "4b0a8c55-0000-4000-8000-000000000001"}
	spec := &Definition{Filename: "invoices.csv", Source: store.File{Size: 20 << 20, SHA256: strings.Repeat("d", 64)}, SMB: smbContract()}
	if smbFinalPath(d, spec) != "acme/invoices/"+d.ID+"-invoices.csv" {
		t.Fatal("final path", smbFinalPath(d, spec))
	}
	root := &Definition{Filename: "invoices.csv", SMB: &SMBDefinition{}}
	if smbFinalPath(d, root) != d.ID+"-invoices.csv" {
		t.Fatal("root path", smbFinalPath(d, root))
	}
	var got map[string]any
	_ = json.Unmarshal(smbReceipt(d, spec, true), &got)
	if got["rename_acknowledged"] != false || got["reconciled"] != true || got["business_acceptance"] != "unknown" || got["encrypted"] != true || got["dialect"] != "3.1.1" ||
		got["share"] != "inbound" || got["server_name"] != "files.partner.test" || got["size_bytes"] != float64(20<<20) || len(got) != 13 {
		t.Fatal(got)
	}
	reconciled, err := historicalSMBOutcome(smbReceipt(d, spec, false))
	if err != nil || reconciled {
		t.Fatal(reconciled, err)
	}
	if _, err := historicalSMBOutcome(json.RawMessage(`{"code":"smb_file_integrity_observed"}`)); err == nil {
		t.Fatal("a receipt without reconciled was accepted")
	}
	effect := smbEffect(d, spec)
	if effect.Protocol != "smb" || effect.FinalPath != smbFinalPath(d, spec) || effect.User != "freightctl-acme" || effect.SMB.PasswordReferenceHash != secure.Digest([]byte("/private/smb-password")) ||
		effect.SMB.Profile != "freightctl-smb3-encrypted-v1" || effect.SMB.Folder != "acme/invoices" {
		t.Fatalf("%+v", effect)
	}
}

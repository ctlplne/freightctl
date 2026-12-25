package delivery

import (
	"slices"
	"strings"
	"testing"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/egress"
	"github.com/ctlplne/freightctl/internal/egress/egresstest"
	"github.com/ctlplne/freightctl/internal/store"
)

// every is one definition of each kind, going to the given address.
func every(t *testing.T, address string) map[string]*Definition {
	t.Helper()
	pin := strings.Repeat("a", 64)
	https := secure.HTTPSReadDestination{Address: address, ServerName: "partner.example", CAFile: "/private/ca.pem", CASHA256: pin, TokenFile: "/private/token", TokenSHA256: pin}
	out := map[string]*Definition{
		"sftp": {Destination: secure.SSHDestination{Address: address}}, "as1": {AS1: as1Contract()}, "as3": {AS3: as3Contract()}, "as4": as4Spec(t),
		"azure": {AzureBlob: azureBlobContract()}, "dav": {DAV: &DAVDefinition{Destination: https}}, "gcs": {GCS: gcsContract()}, "jetstream": {JetStream: jetstreamContract()},
		"oftp2": {OFTP2: &OFTP2Definition{Destination: oftp2Request().Destination}}, "pesit": {PeSIT: &PeSITDefinition{Destination: pesitRequest().Destination}},
		"s3": {S3: s3Contract()}, "smb": {SMB: smbContract()}, "as2": {AS2: &AS2Definition{Target: AS2Target{Address: address}}},
	}
	ftps := contractDefinition()
	out["ftps"] = &ftps
	const id = "4b0a8c55-0000-4000-8000-000000000001"
	out["graph"] = &Definition{GraphDrive: &GraphDriveDefinition{Folder: "Shared-Documents/inbound",
		Destination: secure.GraphDriveDestination{Address: address, ServerName: "graph.example", TokenAddress: address, TokenServerName: "login.example", ContentAddress: address, ContentServerName: "files.example",
			CAFile: "/private/ca.pem", CASHA256: pin, Tenant: id, ClientID: id, CredentialFile: "/private/graph.pem", CredentialSHA256: strings.Repeat("b", 64), DriveID: "b!drive"},
		ReceiverContract: store.GraphDriveReceiverContract{Schema: 1, DocumentSHA256: pin, Visibility: "deferred-commit-session", Overwrite: "conflict-fail", Duplicates: "item-names-delivery-id", Receipt: "quickxor-and-full-readback"}}}
	out["as1"].AS1.Destination.Address, out["as3"].AS3.Destination.Address, out["as4"].AS4.Destination.Address = address, address, address
	out["azure"].AzureBlob.Destination.Address, out["gcs"].GCS.Destination.Address, out["jetstream"].JetStream.Destination.Address = address, address, address
	out["oftp2"].OFTP2.Destination.Address, out["pesit"].PeSIT.Destination.Address = address, address
	out["s3"].S3.Destination.Address, out["smb"].SMB.Destination.Address, out["ftps"].FTPS.Destination.Address = address, address, address
	return out
}

// Whatever the protocol, a server may be named by its DNS name, and an attempt
// says in the same words why it was not made.
func TestEveryKindOfDeliveryAsksWhereItMayGo(t *testing.T) {
	ctx := egresstest.Here(t.Context())
	for address, want := range map[string]string{"10.20.1.1:443": "network_not_allowed", "nobody.invalid:443": "receiver_name_unknown", "127.0.0.1:443": ""} {
		if !egress.ValidAddress(address) {
			t.Fatal(address)
		}
		for name, d := range every(t, address) {
			servers := 1
			if name == "graph" {
				servers = 3 // sign-in, drive and file contents
			}
			if got := d.peerAddresses(); len(got) != servers || slices.ContainsFunc(got, func(a string) bool { return a != address }) {
				t.Errorf("%s goes to %v", name, got)
			}
			if got := unreachable(ctx, d); got != want {
				t.Errorf("%s to %s: %q, want %q", name, address, got, want)
			}
		}
	}
	const named = "files.partner.example:443"
	for name, d := range every(t, named) {
		valid := true
		switch name {
		case "as1":
			valid = d.AS1.ValidRequest()
		case "as3":
			valid = d.AS3.ValidRequest()
		case "as4":
			valid = d.AS4.Destination.Valid()
		case "azure":
			valid = d.AzureBlob.Valid()
		case "ftps":
			valid = validProtocolDefinition(d)
		case "gcs":
			valid = d.GCS.Valid()
		case "jetstream":
			valid = d.JetStream.Valid()
		case "oftp2":
			valid = d.OFTP2.Destination.Valid()
		case "pesit":
			valid = d.PeSIT.Destination.Valid()
		case "s3":
			valid = d.S3.Valid()
		case "smb":
			valid = d.SMB.Valid()
		}
		if !valid {
			t.Errorf("%s refuses %s", name, named)
		}
	}
}

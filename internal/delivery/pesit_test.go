package delivery

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
)

func pesitRequest() *PeSITRequest {
	return &PeSITRequest{
		Destination: secure.PeSITDestination{Address: "127.0.0.1:6330", ServerName: "waarp.test", CAFile: "/private/waarp-ca.pem", CASHA256: strings.Repeat("a", 64)},
		RequesterID: "FREIGHTC", ServerID: "WAARP", PasswordReference: "/private/pesit.password", FileName: "in/ledger.bin", RecordLength: 4096,
		ReceiverContract: store.PeSITReceiverContract{Schema: 1, DocumentSHA256: strings.Repeat("c", 64), Confirmation: "ack-trans-end-counts",
			Duplicates: "resend-same-name-same-bytes", Payload: "binary-exact-octets"},
	}
}

func TestPeSITRequestIsExactAndCannotCarryAnotherProtocolsAuthority(t *testing.T) {
	if _, _, err := requestDestination(Request{Filename: "ledger.bin", PeSIT: pesitRequest()}); err != nil {
		t.Fatal(err)
	}
	refused := []func(*PeSITRequest){
		func(r *PeSITRequest) { r.ServerID = r.RequesterID },
		func(r *PeSITRequest) { r.RequesterID = "" },
		func(r *PeSITRequest) { r.RequesterID = strings.Repeat("R", 25) },
		func(r *PeSITRequest) { r.FileName = "../ledger.bin" },
		func(r *PeSITRequest) { r.FileName = "/in/ledger.bin" },
		func(r *PeSITRequest) { r.FileName = strings.Repeat("a", 77) },
		func(r *PeSITRequest) { r.FileType = 65536 },
		func(r *PeSITRequest) { r.RecordLength = 0 },
		func(r *PeSITRequest) { r.RecordLength = 65528 },
		func(r *PeSITRequest) { r.PasswordReference = r.Destination.CAFile },
		func(r *PeSITRequest) { r.ReceiverContract.Confirmation = "ack-trans-end" },
		func(r *PeSITRequest) { r.ReceiverContract.Duplicates = "receiver-deduplicates" },
		func(r *PeSITRequest) { r.Destination.Address = "waarp.test:6330" },
	}
	for i, change := range refused {
		r := pesitRequest()
		change(r)
		if r.Valid() {
			t.Errorf("refusal %d accepted", i)
		}
	}
	if _, _, err := requestDestination(Request{Filename: "ledger.bin", PeSIT: pesitRequest(), OFTP2: &OFTP2Request{}}); err == nil {
		t.Fatal("a PeSIT request carried OFTP2 authority")
	}
	if _, _, err := requestDestination(Request{Filename: "ledger.bin", PeSIT: pesitRequest(), Directory: "/out"}); err == nil {
		t.Fatal("a PeSIT request carried a directory")
	}
}

func TestPeSITDefinitionFixesItsTransferAndReceipt(t *testing.T) {
	source := store.File{ID: secure.NewID(), Size: 3 << 20, SHA256: strings.Repeat("e", 64)}
	spec := &Definition{Schema: 14, Filename: "ledger.bin", Source: source, PeSIT: &PeSITDefinition{PeSITRequest: *pesitRequest()}}
	mintPeSITIdentity(spec, time.Date(2026, 12, 17, 14, 4, 10, 0, time.UTC))
	p := spec.PeSIT
	if p.TransferID < 1 || p.TransferID > 1<<24-1 || p.Created != "261217140410" || !p.Valid(source) || !validProtocolDefinition(spec) {
		t.Fatalf("minted: %+v", p)
	}
	again := *p
	mintPeSITIdentity(spec, time.Now())
	if *spec.PeSIT != again {
		t.Fatal("minting changed a fixed transfer")
	}
	effect := pesitEffect(spec)
	if effect.Protocol != "pesit" || effect.PeSIT == nil || effect.FinalPath != "in/ledger.bin|"+itoa(p.TransferID)+"|261217140410" ||
		effect.PeSIT.PasswordReference != secure.Digest([]byte("/private/pesit.password")) {
		t.Fatalf("effect: %+v", effect)
	}
	raw := pesitReceipt(spec, pesitOutcome{Records: 769, SyncPoints: 48}, false)
	o, reconciled, err := historicalPeSITOutcome(raw)
	if err != nil || reconciled || o.Records != 769 || strings.Contains(string(raw), "/private") {
		t.Fatalf("receipt: %s %v", raw, err)
	}
	var keys map[string]any
	if json.Unmarshal(raw, &keys) != nil || keys["business_acceptance"] != "unknown" || keys["code"] != "pesit_trans_end_confirmed" {
		t.Fatalf("receipt: %s", raw)
	}
	for _, bad := range []func(*PeSITDefinition){
		func(d *PeSITDefinition) { d.TransferID = 0 },
		func(d *PeSITDefinition) { d.Created = "261317140410" },
		func(d *PeSITDefinition) { d.Created = "2612171404" },
	} {
		d := *p
		bad(&d)
		if d.Valid(source) {
			t.Fatalf("invalid transfer accepted: %+v", d)
		}
	}
	if p.Valid(store.File{ID: source.ID, Size: 0, SHA256: source.SHA256}) {
		t.Fatal("an empty file was accepted")
	}
}

// The expiry of the partner's TLS certificate, as the connection that
// carried the file saw it, rides in the receipt only when there was one,
// survives the rebuild the portable receipt compares exactly, and a
// malformed stored value is refused rather than carried.
func TestPeSITReceiptCarriesThePartnerCertificateExpiryTheConnectionSaw(t *testing.T) {
	source := store.File{ID: secure.NewID(), Size: 3 << 20, SHA256: strings.Repeat("e", 64)}
	spec := &Definition{Schema: 14, Filename: "ledger.bin", Source: source, PeSIT: &PeSITDefinition{PeSITRequest: *pesitRequest()}}
	mintPeSITIdentity(spec, time.Date(2026, 12, 17, 14, 4, 10, 0, time.UTC))
	var fields map[string]any
	if _ = json.Unmarshal(pesitReceipt(spec, pesitOutcome{Records: 769, SyncPoints: 48, ReceiverNotAfter: receiverNotAfterText(time.Time{})}, false), &fields); fields["receiver_certificate_not_after"] != nil {
		t.Fatal("a receipt without a seen certificate named an expiry:", fields)
	}
	notAfter := time.Date(2027, 3, 1, 13, 0, 0, 500, time.FixedZone("CET", 3600))
	for _, o := range []pesitOutcome{
		{Records: 769, SyncPoints: 48, ReceiverNotAfter: receiverNotAfterText(notAfter)},
		{Records: 769, SyncPoints: 48, Resent: true, ResumedAt: 12, ReceiverNotAfter: receiverNotAfterText(notAfter)},
	} {
		raw := pesitReceipt(spec, o, o.Resent)
		fields = nil
		if _ = json.Unmarshal(raw, &fields); fields["receiver_certificate_not_after"] != "2027-03-01T12:00:00Z" {
			t.Fatalf("receipt: %s", raw)
		}
		outcome, reconciled, err := historicalPeSITOutcome(raw)
		if err != nil || reconciled != o.Resent || string(pesitReceipt(spec, outcome, reconciled)) != string(raw) {
			t.Fatalf("receipt does not round trip: %s %v", raw, err)
		}
		if _, _, err = historicalPeSITOutcome([]byte(strings.Replace(string(raw), "2027-03-01T12:00:00Z", "2027-03-01T12:00:00.5Z", 1))); err == nil {
			t.Fatal("a malformed stored expiry was carried")
		}
	}
}

func TestPeSITPasswordReferenceMustHoldOneToEightPrintableCharacters(t *testing.T) {
	dir := t.TempDir()
	for value, ok := range map[string]bool{"Pw.4711z\n": true, "a": true, "": false, "TooLong12": false, "with space": false, "tab\there": false} {
		ref := filepath.Join(dir, secure.NewID())
		if err := os.WriteFile(ref, []byte(value), 0o600); err != nil {
			t.Fatal(err)
		}
		secret, got, err := readPeSITPassword(ref)
		if (err == nil) != ok {
			t.Errorf("%q: %v", value, err)
		}
		if err == nil {
			if string(got) != strings.TrimRight(value, "\n") {
				t.Errorf("%q read as %q", value, got)
			}
			secret.Close()
		}
	}
}

func itoa(n int) string { b, _ := json.Marshal(n); return string(b) }

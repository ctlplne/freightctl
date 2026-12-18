package delivery

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
)

func jetstreamContract() *JetStreamDefinition {
	return &JetStreamDefinition{Destination: JetStreamDestination{Address: "127.0.0.1:4222", ServerName: "nats.example", CAFile: "/private/receiver-ca.pem", CASHA256: strings.Repeat("a", 64), User: "freightctl", PasswordFile: "/private/receiver.password", PasswordSHA256: strings.Repeat("b", 64)},
		Stream: "FILES", Subject: "files.acme.invoices", ReceiverContract: store.JetStreamReceiverContract{Schema: 1, DocumentSHA256: strings.Repeat("c", 64), Acknowledgement: "jetstream-puback", Duplicates: "nats-msg-id-window", Receipt: "stream-last-by-subject"}}
}

func TestJetStreamDefinitionRefusesWildcardsWeakerContractsAndLooseReferences(t *testing.T) {
	if !jetstreamContract().Valid() {
		t.Fatal("the exact profile was refused")
	}
	for name, change := range map[string]func(*JetStreamDefinition){
		"wildcard subject":     func(j *JetStreamDefinition) { j.Subject = "files.*" },
		"full wildcard":        func(j *JetStreamDefinition) { j.Subject = "files.>" },
		"empty token":          func(j *JetStreamDefinition) { j.Subject = "files..acme" },
		"long subject":         func(j *JetStreamDefinition) { j.Subject = strings.Repeat("a", 201) },
		"stream wildcard":      func(j *JetStreamDefinition) { j.Stream = "FILES.>" },
		"host name address":    func(j *JetStreamDefinition) { j.Destination.Address = "nats.example:4222" },
		"unspecified address":  func(j *JetStreamDefinition) { j.Destination.Address = "0.0.0.0:4222" },
		"relative CA":          func(j *JetStreamDefinition) { j.Destination.CAFile = "receiver-ca.pem" },
		"dotted password":      func(j *JetStreamDefinition) { j.Destination.PasswordFile = "/private/../receiver.password" },
		"unpinned CA":          func(j *JetStreamDefinition) { j.Destination.CASHA256 = "" },
		"user with space":      func(j *JetStreamDefinition) { j.Destination.User = "free ightctl" },
		"core publish":         func(j *JetStreamDefinition) { j.ReceiverContract.Acknowledgement = "core-publish" },
		"no duplicate window":  func(j *JetStreamDefinition) { j.ReceiverContract.Duplicates = "none" },
		"no read-back receipt": func(j *JetStreamDefinition) { j.ReceiverContract.Receipt = "acknowledgement-only" },
		"contract version":     func(j *JetStreamDefinition) { j.ReceiverContract.Schema = 2 },
	} {
		j := jetstreamContract()
		change(j)
		if j.Valid() {
			t.Fatal("admitted:", name)
		}
	}
	var nilDefinition *JetStreamDefinition
	if nilDefinition.Valid() {
		t.Fatal("a missing definition was valid")
	}
}

func TestJetStreamRequestCannotCarryAnotherProtocolsAuthority(t *testing.T) {
	ok := Request{Filename: "invoices.csv", JetStream: jetstreamContract()}
	if _, _, err := requestDestination(ok); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*Request){
		"directory":  func(r *Request) { r.Directory = "/inbox" },
		"ssh":        func(r *Request) { r.Address = "127.0.0.1:22" },
		"dav":        func(r *Request) { r.DAV = &DAVDefinition{} },
		"ftps":       func(r *Request) { r.FTPS = &FTPSDefinition{} },
		"filename":   func(r *Request) { r.Filename = "../x" },
		"bad stream": func(r *Request) { r.JetStream.Stream = "" },
	} {
		r := Request{Filename: "invoices.csv", JetStream: jetstreamContract()}
		change(&r)
		if _, _, err := requestDestination(r); err != ErrInput {
			t.Fatal("admitted:", name, err)
		}
	}
	d := Definition{Schema: 5, Filename: "invoices.csv", JetStream: jetstreamContract()}
	if !validProtocolDefinition(&d) {
		t.Fatal("stored schema5 definition refused")
	}
	for name, change := range map[string]func(*Definition){
		"schema 3":   func(d *Definition) { d.Schema = 3 },
		"directory":  func(d *Definition) { d.Directory = "/inbox" },
		"encryption": func(d *Definition) { d.Encryption = &store.EncryptionPolicy{} },
		"workflow":   func(d *Definition) { d.Binding = &store.ExecutionBinding{} },
	} {
		bad := Definition{Schema: 5, Filename: "invoices.csv", JetStream: jetstreamContract()}
		change(&bad)
		if validProtocolDefinition(&bad) {
			t.Fatal("admitted:", name)
		}
	}
	for _, schema := range []int{1, 2, 3, 4} {
		mixed := Definition{Schema: schema, Filename: "invoices.csv", Directory: "/inbox", JetStream: jetstreamContract()}
		if validProtocolDefinition(&mixed) {
			t.Fatal("JetStream authority entered schema", schema)
		}
	}
}

func TestJetStreamReceiptNeverClaimsAcceptanceAndRoundTripsForPortableExport(t *testing.T) {
	spec := &Definition{Schema: 5, Filename: "invoices.csv", JetStream: jetstreamContract(), Source: store.File{ID: secure.NewID(), Size: 12, SHA256: strings.Repeat("d", 64)}}
	d := &store.Delivery{ID: secure.NewID()}
	effect := jetstreamEffect(d, spec)
	raw, _ := json.Marshal(effect)
	if effect.FinalPath != "files.acme.invoices."+d.ID || effect.Directory != "" || strings.Contains(string(raw), "/private/") {
		t.Fatalf("effect: %s", raw)
	}
	for _, reconciled := range []bool{false, true} {
		receipt := jetstreamReceipt(d, spec, jetstreamOutcome{Sequence: 7, Published: true, Duplicate: true}, reconciled)
		var o map[string]any
		if json.Unmarshal(receipt, &o) != nil || o["business_acceptance"] != "unknown" || o["consumer_processing"] != "unknown" || o["sequence"] != float64(7) {
			t.Fatalf("receipt: %s", receipt)
		}
		// Reconciliation saw only the stored message, never an acknowledgement.
		if reconciled && (o["publish_acknowledged"] != false || o["duplicate_acknowledged"] != false) {
			t.Fatalf("reconciled receipt invented an acknowledgement: %s", receipt)
		}
		outcome, again, err := historicalJetStreamOutcome(receipt)
		if err != nil || again != reconciled || string(jetstreamReceipt(d, spec, outcome, again)) != string(receipt) {
			t.Fatal("receipt does not round-trip for portable export")
		}
	}
	if _, _, err := historicalJetStreamOutcome(json.RawMessage(`{"code":"jetstream_publish_intent_committed"}`)); err == nil {
		t.Fatal("an intent observation was treated as a receipt")
	}
}

// The expiry of the server certificate the publishing connection saw rides
// in the receipt only when there was one, as a UTC time to the second, and
// survives the rebuild the portable receipt compares exactly. A malformed
// one in a stored record is refused rather than carried.
func TestJetStreamReceiptCarriesTheServerCertificateExpiryThePublishSaw(t *testing.T) {
	spec := &Definition{Schema: 5, Filename: "invoices.csv", JetStream: jetstreamContract(), Source: store.File{ID: secure.NewID(), Size: 12, SHA256: strings.Repeat("d", 64)}}
	d := &store.Delivery{ID: secure.NewID()}
	var o map[string]any
	if _ = json.Unmarshal(jetstreamReceipt(d, spec, jetstreamOutcome{Sequence: 7, Published: true}, false), &o); o["receiver_certificate_not_after"] != nil {
		t.Fatal("a receipt without a seen certificate named an expiry:", o)
	}
	notAfter := time.Date(2027, 3, 1, 13, 0, 0, 500, time.FixedZone("CET", 3600))
	stored := jetstreamReceipt(d, spec, jetstreamOutcome{Sequence: 7, Published: true, NotAfter: notAfter}, false)
	o = nil
	if _ = json.Unmarshal(stored, &o); o["receiver_certificate_not_after"] != "2027-03-01T12:00:00Z" {
		t.Fatal("receipt expiry:", o)
	}
	outcome, reconciled, err := historicalJetStreamOutcome(stored)
	if err != nil || reconciled || string(jetstreamReceipt(d, spec, outcome, reconciled)) != string(stored) {
		t.Fatalf("rebuilt receipt differs: %s %v", jetstreamReceipt(d, spec, outcome, reconciled), err)
	}
	for _, bad := range []string{"soon", "2027-03-01T12:00:00.5Z", "2027-03-01T13:00:00+01:00"} {
		if _, _, err = historicalJetStreamOutcome([]byte(strings.Replace(string(stored), "2027-03-01T12:00:00Z", bad, 1))); err == nil {
			t.Fatal("a malformed stored expiry was carried:", bad)
		}
	}
}

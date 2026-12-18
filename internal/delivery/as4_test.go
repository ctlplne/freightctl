package delivery

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
)

func as4Request() *AS4Request {
	return &AS4Request{
		Destination: secure.AS4Destination{Address: "127.0.0.1:8443", ServerName: "as4.partner.test", Path: "/holodeckb2b/as4", CAFile: "/private/as4-ca.pem", CASHA256: strings.Repeat("a", 64)},
		Keys: secure.AS4Keys{SignerKey: "/private/as4-sender.p8", SignerCertificate: "/private/as4-sender.der", SignerPin: strings.Repeat("b", 64),
			ReceiverCertificate: "/private/as4-receiver.der", ReceiverPin: strings.Repeat("e", 64)},
		From: secure.AS4Party{ID: "urn:freightctl:acme", Role: "Sender"}, To: secure.AS4Party{ID: "urn:partner:receiver", Role: "Receiver"},
		Agreement: "urn:agreement:invoices", Service: "Invoices", ServiceType: "urn:services", Action: "Deliver", ConversationID: "c-1", PayloadMIME: "text/csv",
		ReceiverContract: store.AS4ReceiverContract{Schema: 1, DocumentSHA256: strings.Repeat("c", 64), Receipt: "signed-nrr-response", Duplicates: "duplicate-elimination", Payload: "octet-stream-exact-bytes"},
	}
}

func as4Spec(t *testing.T) *Definition {
	t.Helper()
	source := store.File{ID: "4b0a8c55-0000-4000-8000-000000000001", Size: 20, SHA256: strings.Repeat("d", 64)}
	r := as4Request()
	spec := &Definition{Schema: 12, Filename: "invoices.csv", Source: source,
		AS4: &AS4Definition{Destination: r.Destination, Keys: r.Keys, Message: r.message(source, "", "", ""), ReceiverContract: r.ReceiverContract}}
	mintAS4Identity(spec, time.Date(2026, 12, 4, 12, 0, 0, 123e6, time.UTC))
	return spec
}

func TestAS4RequestIsExactAndCannotCarryAnotherProtocolsAuthority(t *testing.T) {
	if _, _, err := requestDestination(Request{Filename: "invoices.csv", AS4: as4Request()}); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*Request){
		"directory":       func(r *Request) { r.Directory = "/inbox" },
		"ssh":             func(r *Request) { r.Address = "127.0.0.1:22" },
		"smb":             func(r *Request) { r.SMB = smbContract() },
		"gcs":             func(r *Request) { r.GCS = gcsContract() },
		"as2":             func(r *Request) { r.AS2 = &AS2Selection{} },
		"filename":        func(r *Request) { r.Filename = "../x" },
		"host address":    func(r *Request) { r.AS4.Destination.Address = "as4.partner.test:8443" },
		"unpinned CA":     func(r *Request) { r.AS4.Destination.CASHA256 = "" },
		"relative key":    func(r *Request) { r.AS4.Keys.SignerKey = "sender.p8" },
		"key is cert":     func(r *Request) { cert := r.AS4.Keys.SignerCertificate; r.AS4.Keys.SignerKey = cert },
		"same pins":       func(r *Request) { k := &r.AS4.Keys; k.ReceiverPin = k.SignerPin },
		"same party":      func(r *Request) { r.AS4.To.ID = r.AS4.From.ID },
		"party space":     func(r *Request) { r.AS4.From.ID = "acme corp" },
		"MIME parameter":  func(r *Request) { r.AS4.PayloadMIME = "text/csv; charset=utf-8" },
		"no receipt":      func(r *Request) { r.AS4.ReceiverContract.Receipt = "none" },
		"no dedup":        func(r *Request) { r.AS4.ReceiverContract.Duplicates = "none" },
		"transformed":     func(r *Request) { r.AS4.ReceiverContract.Payload = "text-canonicalised" },
		"contract 2":      func(r *Request) { r.AS4.ReceiverContract.Schema = 2 },
		"unhashed reader": func(r *Request) { r.AS4.ReceiverContract.DocumentSHA256 = "" },
	} {
		r := Request{Filename: "invoices.csv", AS4: as4Request()}
		change(&r)
		if _, _, err := requestDestination(r); err == nil {
			t.Error("admitted:", name)
		}
	}
	if _, _, err := requestDestination(Request{Filename: "invoices.csv", SMB: smbContract(), AS4: as4Request()}); err == nil {
		t.Fatal("an SMB request carried AS4 authority")
	}
}

func TestAS4DefinitionFixesTheMessageIdentityAndBindsTheBytes(t *testing.T) {
	spec := as4Spec(t)
	m := spec.AS4.Message
	if m.Timestamp != "2026-12-04T12:00:00.123Z" || !strings.HasSuffix(m.MessageID, "@freightctl.invalid") || m.MessageID == m.PayloadID ||
		m.PayloadSHA256 != spec.Source.SHA256 || m.PayloadSize != spec.Source.Size {
		t.Fatalf("message %+v", m)
	}
	// A minted identity is never minted again.
	mintAS4Identity(spec, time.Now())
	if spec.AS4.Message != m {
		t.Fatal("the message identity changed")
	}
	if !validProtocolDefinition(spec) {
		t.Fatal("schema12 refused")
	}
	for name, change := range map[string]func(*Definition){
		"other schema":    func(d *Definition) { d.Schema = 11 },
		"mixed smb":       func(d *Definition) { d.SMB = smbContract() },
		"mixed s3":        func(d *Definition) { d.S3 = s3Contract() },
		"directory":       func(d *Definition) { d.Directory = "/inbox" },
		"encryption":      func(d *Definition) { d.Encryption = &store.EncryptionPolicy{} },
		"other bytes":     func(d *Definition) { d.Source.SHA256 = strings.Repeat("f", 64) },
		"other size":      func(d *Definition) { d.Source.Size = 21 },
		"unminted":        func(d *Definition) { d.AS4.Message.MessageID = "" },
		"loose time":      func(d *Definition) { d.AS4.Message.Timestamp = "2026-12-04T12:00:00Z" },
		"foreign id":      func(d *Definition) { d.AS4.Message.MessageID = "m@example.test" },
		"no as4":          func(d *Definition) { d.AS4 = nil },
		"trailing dot":    func(d *Definition) { d.Filename = "invoices." },
		"weak contract":   func(d *Definition) { d.AS4.ReceiverContract.Receipt = "none" },
		"same key ref":    func(d *Definition) { cert := d.AS4.Keys.SignerCertificate; d.AS4.Keys.SignerKey = cert },
		"unpinned recv":   func(d *Definition) { d.AS4.Keys.ReceiverPin = "" },
		"no conversation": func(d *Definition) { d.AS4.Message.ConversationID = "" },
	} {
		d := as4Spec(t)
		change(d)
		if validProtocolDefinition(d) {
			t.Error("admitted:", name)
		}
	}
	smb := &Definition{Schema: 11, Filename: "invoices.csv", SMB: smbContract(), AS4: as4Spec(t).AS4}
	if validProtocolDefinition(smb) {
		t.Fatal("an SMB definition carried AS4 authority")
	}
}

func TestAS4EffectAndReceiptNameWhatTheReviewerApprovedAndNeverBusinessAcceptance(t *testing.T) {
	spec := as4Spec(t)
	effect := as4Effect(spec)
	a := spec.AS4
	pins := a.Keys
	if effect.Protocol != "as4" || effect.Address != a.Destination.Address || effect.User != "" || effect.FinalPath != a.Message.MessageID ||
		effect.AS4.Profile != as4Profile || effect.AS4.Path != a.Destination.Path || effect.AS4.To != "urn:partner:receiver" ||
		effect.AS4.SignerPin != pins.SignerPin || effect.AS4.ReceiverPin != pins.ReceiverPin {
		t.Fatalf("effect %+v %+v", effect, effect.AS4)
	}
	raw, _ := json.Marshal(effect)
	if strings.Contains(string(raw), "/private/") {
		t.Fatal("the reviewed effect names a key reference")
	}
	refs := []secure.AS4Reference{{URI: "#freightctl-messaging", Digest: "x"}, {URI: "#freightctl-body", Digest: "y"}, {URI: "cid:" + a.Message.PayloadID, Digest: "z"}}
	var got map[string]any
	_ = json.Unmarshal(as4Receipt(spec, as4Outcome{ReceiptID: "r-1", SHA256: strings.Repeat("9", 64), References: refs}, true), &got)
	if got["code"] != "as4_receipt_verified" || got["business_acceptance"] != "unknown" || got["reconciled"] != true || got["message_id"] != a.Message.MessageID ||
		got["receiver_certificate_sha256"] != a.Keys.ReceiverPin || got["size_bytes"] != float64(20) || len(got) != 13 {
		t.Fatal(got)
	}
	outcome, reconciled, err := historicalAS4Outcome(as4Receipt(spec, as4Outcome{ReceiptID: "r-1", SHA256: strings.Repeat("9", 64), References: refs}, false))
	if err != nil || reconciled || outcome.ReceiptID != "r-1" || len(outcome.References) != 3 {
		t.Fatal(outcome, err)
	}
	if _, _, err := historicalAS4Outcome([]byte(`{"receipt_message_id":"r-1"}`)); err == nil {
		t.Fatal("a receipt without its reconciliation flag was accepted")
	}
}

// The expiry of the certificate the POST saw rides in the receipt only when
// there was one, as a UTC time to the second, and survives the rebuild the
// portable receipt compares against the stored record. A malformed one in a
// stored record is refused rather than carried.
func TestAS4ReceiptCarriesTheReceiverCertificateExpiryThePostSaw(t *testing.T) {
	spec := as4Spec(t)
	refs := []secure.AS4Reference{{URI: "#freightctl-messaging", Digest: "x"}, {URI: "#freightctl-body", Digest: "y"}, {URI: "cid:" + spec.AS4.Message.PayloadID, Digest: "z"}}
	base := as4Outcome{ReceiptID: "r-1", SHA256: strings.Repeat("9", 64), References: refs}
	var got map[string]any
	if _ = json.Unmarshal(as4Receipt(spec, base.withReceiverNotAfter(time.Time{}), false), &got); len(got) != 13 || got["receiver_certificate_not_after"] != nil {
		t.Fatal("a receipt without a seen certificate named an expiry:", got)
	}
	notAfter := time.Date(2027, 3, 1, 13, 0, 0, 500, time.FixedZone("CET", 3600))
	stored := as4Receipt(spec, base.withReceiverNotAfter(notAfter), false)
	got = nil
	if _ = json.Unmarshal(stored, &got); len(got) != 14 || got["receiver_certificate_not_after"] != "2027-03-01T12:00:00Z" {
		t.Fatal("receipt expiry:", got)
	}
	outcome, reconciled, err := historicalAS4Outcome(stored)
	if err != nil || reconciled || string(as4Receipt(spec, outcome, reconciled)) != string(stored) {
		t.Fatalf("rebuilt receipt differs: %s %v", as4Receipt(spec, outcome, reconciled), err)
	}
	bad := strings.Replace(string(stored), "2027-03-01T12:00:00Z", "soon", 1)
	if _, _, err = historicalAS4Outcome([]byte(bad)); err == nil {
		t.Fatal("a malformed stored expiry was carried")
	}
}

func TestAS4GzipContractSendsOneDeterministicMemberOfExactlyTheAcceptedBytes(t *testing.T) {
	r := as4Request()
	r.ReceiverContract.Payload = AS4PayloadGzip
	if _, _, err := requestDestination(Request{Filename: "invoices.csv", AS4: r}); err != nil {
		t.Fatal("the gzip contract must be accepted", err)
	}
	data := []byte(strings.Repeat("invoice 1001;net 30;EUR 1200.00\r\n", 4000))
	dir := t.TempDir()
	path := dir + "/accepted"
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	source, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()
	accepted := store.File{Size: int64(len(data)), SHA256: secure.Digest(data)}
	first, err := gzipAS4(source, accepted)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	second, err := gzipAS4(source, accepted)
	if err != nil {
		t.Fatal(err)
	}
	name := second.file.Name()
	second.Close()
	if _, err := os.Stat(name); !os.IsNotExist(err) {
		t.Fatal("the temporary member must be removed on close")
	}
	if first.sha256 != second.sha256 || first.size != second.size || first.size >= accepted.Size {
		t.Fatalf("the same bytes must compress to the same, smaller member: %+v %+v", first, second)
	}
	member, err := os.ReadFile(first.file.Name())
	if err != nil || secure.Digest(member) != first.sha256 || int64(len(member)) != first.size {
		t.Fatal("the recorded digest must be the member's")
	}
	z, err := gzip.NewReader(bytes.NewReader(member))
	if err != nil {
		t.Fatal(err)
	}
	z.Multistream(false)
	plain, err := io.ReadAll(z)
	if err != nil || !bytes.Equal(plain, data) || z.Header.Name != "" || !z.Header.ModTime.IsZero() {
		t.Fatalf("the member must hold exactly the accepted bytes with an empty header: %v", err)
	}
	// A source that no longer reads as the accepted bytes is never sent.
	for _, wrong := range []store.File{{Size: accepted.Size, SHA256: strings.Repeat("0", 64)}, {Size: accepted.Size - 1, SHA256: accepted.SHA256}} {
		if p, err := gzipAS4(source, wrong); !errors.Is(err, ErrAS4Source) {
			p.Close()
			t.Fatalf("changed source compressed: %v", err)
		}
	}
	// The receipt names the signed member only under the gzip contract.
	spec := as4Spec(t)
	o := as4Outcome{ReceiptID: "r@partner", SHA256: strings.Repeat("f", 64), CompressedSHA256: first.sha256, CompressedSize: first.size}
	var plainReceipt map[string]any
	_ = json.Unmarshal(as4Receipt(spec, o, false), &plainReceipt)
	if _, ok := plainReceipt["compressed_sha256"]; ok {
		t.Fatal("an exact-bytes receipt must not name a compressed member")
	}
	spec.AS4.ReceiverContract.Payload = AS4PayloadGzip
	var gzReceipt map[string]any
	_ = json.Unmarshal(as4Receipt(spec, o, false), &gzReceipt)
	if gzReceipt["compressed_sha256"] != first.sha256 || gzReceipt["compressed_size_bytes"] != float64(first.size) || gzReceipt["sha256"] != spec.Source.SHA256 {
		t.Fatalf("gzip receipt: %v", gzReceipt)
	}
}

func TestAS4PullOfferIsExactlyOneRouteAndNeverOurOwnKey(t *testing.T) {
	pull := func() *AS4Request {
		r := as4Request()
		r.Destination = secure.AS4Destination{}
		r.Pull = &AS4PullOffer{MPC: "urn:freightctl:mpc:outbox", PullerCert: "/private/as4-puller.der", PullerPin: strings.Repeat("e", 64)}
		return r
	}
	if !pull().Valid() {
		t.Fatal("an exact pull offer was refused")
	}
	// The partner may sign its pulls with its receipt key.
	same := pull()
	same.Pull.PullerCert, same.Pull.PullerPin = same.Keys.ReceiverCertificate, same.Keys.ReceiverPin
	if !same.Valid() {
		t.Fatal("a puller that is the receipt signer was refused")
	}
	for name, change := range map[string]func(*AS4Request){
		"both routes":       func(r *AS4Request) { r.Destination = as4Request().Destination },
		"loose channel":     func(r *AS4Request) { r.Pull.MPC = "a b" },
		"relative puller":   func(r *AS4Request) { r.Pull.PullerCert = "puller.der" },
		"puller is signer":  func(r *AS4Request) { r.Pull.PullerPin = r.Keys.SignerPin },
		"puller is our key": func(r *AS4Request) { r.Pull.PullerCert = r.Keys.SignerKey },
	} {
		r := pull()
		change(r)
		if r.Valid() {
			t.Errorf("%s: accepted", name)
		}
	}
	// The reviewed effect names the channel and the puller, no endpoint.
	spec := as4Spec(t)
	spec.AS4.Destination, spec.AS4.Pull = secure.AS4Destination{}, pull().Pull
	e := as4Effect(spec)
	if e.Address != "" || e.AS4.Profile != as4PullProfile || e.AS4.MPC != "urn:freightctl:mpc:outbox" || e.AS4.PullerPin != strings.Repeat("e", 64) || e.AS4.ServerName != "" {
		t.Fatalf("pull effect: %+v %+v", e, e.AS4)
	}
	var receipt map[string]any
	_ = json.Unmarshal(as4Receipt(spec, as4Outcome{ReceiptID: "r@partner", SHA256: strings.Repeat("f", 64)}, false), &receipt)
	if receipt["mpc"] != "urn:freightctl:mpc:outbox" || receipt["server_name"] != nil || receipt["path"] != nil {
		t.Fatalf("pull receipt: %v", receipt)
	}
}

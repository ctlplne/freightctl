package delivery

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/as2"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/mailsend"
	"github.com/ctlplne/freightctl/internal/store"
)

func as1Contract() *AS1Definition {
	return &AS1Definition{Destination: AS1Destination{Address: "127.0.0.1:465", ServerName: "mx.partner.example", CAFile: "/private/partner-ca.pem", CASHA256: strings.Repeat("a", 64)},
		From: "edi@files.example.net", To: "as1@partner.example",
		SignerCertificate: "/private/our-signer.der", SignerCertificateSHA256: strings.Repeat("b", 64), SignerKey: "/private/our-signer.pkcs8",
		RecipientCertificate: "/private/partner.der", RecipientCertificateSHA256: strings.Repeat("c", 64),
		ReceiptSignerCertificate: "/private/partner-receipt.der", ReceiptSignerCertificateSHA256: strings.Repeat("d", 64),
		ReceiptDirectory: "/inbound/edi",
		ReceiverContract: store.AS1ReceiverContract{Schema: 1, DocumentSHA256: strings.Repeat("e", 64), Acceptance: "smtp-250-queued", Receipt: "signed-mdn-sha256"}}
}

func TestAS1DefinitionRefusesLooseAddressesReferencesAndContracts(t *testing.T) {
	if !as1Contract().ValidRequest() || as1Contract().Valid() {
		t.Fatal("a request must not carry the computed entity hash, and a stored definition must")
	}
	stored := as1Contract()
	stored.SignedEntitySHA256 = strings.Repeat("f", 64)
	if !stored.Valid() || stored.ValidRequest() {
		t.Fatal("the exact stored profile was refused or accepted as a request")
	}
	for name, change := range map[string]func(*AS1Definition){
		"host name address":        func(a *AS1Definition) { a.Destination.Address = "mx.partner.example:465" },
		"unpinned CA":              func(a *AS1Definition) { a.Destination.CASHA256 = "" },
		"relative CA":              func(a *AS1Definition) { a.Destination.CAFile = "partner-ca.pem" },
		"dotted key":               func(a *AS1Definition) { a.SignerKey = "/private/../our-signer.pkcs8" },
		"display-name From":        func(a *AS1Definition) { a.From = "EDI <edi@files.example.net>" },
		"uppercase route":          func(a *AS1Definition) { a.From = "EDI@files.example.net" },
		"second recipient":         func(a *AS1Definition) { a.To = "as1@partner.example,audit@partner.example" },
		"uppercase domain":         func(a *AS1Definition) { a.To = "as1@Partner.Example" },
		"unpinned signer":          func(a *AS1Definition) { a.SignerCertificateSHA256 = "" },
		"short recipient pin":      func(a *AS1Definition) { a.RecipientCertificateSHA256 = "abc" },
		"uppercase receipt pin":    func(a *AS1Definition) { a.ReceiptSignerCertificateSHA256 = strings.Repeat("D", 64) },
		"unknown envelope":         func(a *AS1Definition) { a.EnvelopeProfile = "des-ede3" },
		"root receipt directory":   func(a *AS1Definition) { a.ReceiptDirectory = "/" },
		"control receipt folder":   func(a *AS1Definition) { a.ReceiptDirectory = "/.freightctl/x" },
		"relative receipt folder":  func(a *AS1Definition) { a.ReceiptDirectory = "inbound/edi" },
		"unsigned receipt":         func(a *AS1Definition) { a.ReceiverContract.Receipt = "unsigned-mdn" },
		"acceptance as business":   func(a *AS1Definition) { a.ReceiverContract.Acceptance = "business-accepted" },
		"contract version":         func(a *AS1Definition) { a.ReceiverContract.Schema = 2 },
		"computed hash in request": func(a *AS1Definition) { a.SignedEntitySHA256 = strings.Repeat("f", 64) },
	} {
		a := as1Contract()
		change(a)
		if a.ValidRequest() {
			t.Error("admitted:", name)
		}
	}
	var missing *AS1Definition
	if missing.ValidRequest() || missing.Valid() {
		t.Fatal("a missing definition was valid")
	}
}

func TestAS1RequestCannotCarryAnotherProtocolsAuthority(t *testing.T) {
	ok := Request{Filename: "invoice-850.x12", AS1: as1Contract()}
	if _, _, err := requestDestination(ok); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*Request){
		"directory": func(r *Request) { r.Directory = "/outbox" },
		"ssh":       func(r *Request) { r.Address = "127.0.0.1:22" },
		"dav":       func(r *Request) { r.DAV = &DAVDefinition{} },
		"ftps":      func(r *Request) { r.FTPS = &FTPSDefinition{} },
		"as2":       func(r *Request) { r.AS2 = &AS2Selection{} },
		"jetstream": func(r *Request) { r.JetStream = jetstreamContract() },
		"filename":  func(r *Request) { r.Filename = "../x" },
	} {
		r := ok
		change(&r)
		if _, _, err := requestDestination(r); err == nil {
			t.Error("AS1 request admitted", name)
		}
	}
	stored := as1Contract()
	stored.SignedEntitySHA256 = strings.Repeat("f", 64)
	for schema := 1; schema <= 6; schema++ {
		d := Definition{Schema: schema, Filename: "invoice-850.x12", AS1: stored}
		if validProtocolDefinition(&d) != (schema == 6) {
			t.Fatal("AS1 authority valid under schema", schema)
		}
	}
	mixed := Definition{Schema: 6, Filename: "invoice-850.x12", AS1: stored, JetStream: jetstreamContract()}
	if validProtocolDefinition(&mixed) {
		t.Fatal("schema 6 admitted JetStream authority")
	}
}

// The signed entity depends only on the name and bytes, so the MIC fixed at
// creation is what Work rebuilds; the message is valid for SMTP as written.
func TestAS1EntityAndMessageAreStableAndTransportSafe(t *testing.T) {
	data := make([]byte, 5000)
	secure.FillRandom(data)
	if secure.Digest(as1Entity("a.x12", data)) != secure.Digest(as1Entity("a.x12", data)) ||
		secure.Digest(as1Entity("a.x12", data)) == secure.Digest(as1Entity("b.x12", data)) {
		t.Fatal("signed entity is not a function of exactly the name and bytes")
	}
	spec := &Definition{Filename: "a.x12", AS1: as1Contract()}
	d := &store.Delivery{ID: "560c7064-e908-42b7-82a0-b45aa56c7828"}
	message := as1Message(d, spec, data, time.Date(2026, 12, 4, 6, 0, 0, 0, time.UTC))
	if !mailsend.ValidMessage(message) {
		t.Fatal("AS1 message is not transport safe")
	}
	for _, want := range []string{"Message-ID: <560c7064-e908-42b7-82a0-b45aa56c7828@files.example.net>\r\n", "Disposition-Notification-To: <edi@files.example.net>\r\n",
		"Disposition-Notification-Options: " + as1ReceiptOption + "\r\n", "smime-type=authEnveloped-data"} {
		if !strings.Contains(string(message), want) {
			t.Fatal("AS1 message lacks", want)
		}
	}
	if !as2.SignedReceiptRequested(as1ReceiptOption) {
		t.Fatal("our receipt request is not one our own receiver accepts")
	}
	if got := as1ReceiptPath(d, spec); got != "/inbound/edi/mail-"+secure.Digest([]byte("edi\n<560c7064-e908-42b7-82a0-b45aa56c7828@files.example.net>"))[:24]+"/as1-partner-mdn.mime" {
		t.Fatal("receipt path differs from the mail drop's folder naming:", got)
	}
}

func TestAS1ReceiptCanonicalizationRefusesInventedFields(t *testing.T) {
	stored := as1Contract()
	stored.SignedEntitySHA256 = strings.Repeat("f", 64)
	spec := &Definition{Filename: "a.x12", Source: store.File{Size: 10, SHA256: strings.Repeat("1", 64)}, AS1: stored}
	d := &store.Delivery{ID: "560c7064-e908-42b7-82a0-b45aa56c7828", State: "succeeded"}
	mdn := as2.VerifiedMDN{Profile: as2.DispositionProfile, Disposition: "processed", MessageIDSHA256: secure.Digest([]byte(as1MessageID(d, spec))),
		ContentMIC: stored.SignedEntitySHA256, ContentMICStatus: "matched", SignerSHA256: stored.ReceiptSignerCertificateSHA256,
		ReportSHA256: strings.Repeat("2", 64), SignatureSHA256: strings.Repeat("3", 64), ReceiverDurability: "unknown", BusinessAcceptance: "unknown"}
	d.Observation = as1Receipt(d, spec, mdn, strings.Repeat("4", 64), "")
	if _, err := canonicalAS1Receipt(d, spec); err != nil {
		t.Fatal("honest receipt refused", err)
	}
	// The handoff's certificate expiry (migration 175) is kept exactly, as
	// the pending delivery held it; only a UTC time to the second.
	withExpiry := *d
	withExpiry.Observation = as1Receipt(d, spec, mdn, strings.Repeat("4", 64), "2026-12-20T11:00:00Z")
	if got, err := canonicalAS1Receipt(&withExpiry, spec); err != nil || !strings.Contains(string(got), `"receiver_certificate_not_after":"2026-12-20T11:00:00Z"`) {
		t.Fatal("a receipt with the handoff's certificate expiry", string(got), err)
	}
	pending := &store.Delivery{State: "ambiguous", Observation: as1Pending(time.Date(2026, 12, 20, 11, 0, 0, 0, time.FixedZone("IST", 19800)))}
	if got := as1HandoffNotAfter(pending); got != "2026-12-20T05:30:00Z" {
		t.Fatal("the pending delivery's expiry", got)
	}
	if got := as1HandoffNotAfter(&store.Delivery{State: "ambiguous", Observation: as1Pending(time.Time{})}); got != "" {
		t.Fatal("an unknown expiry", got)
	}
	for name, change := range map[string]func(map[string]any){
		"business accepted": func(o map[string]any) { o["mdn"].(map[string]any)["business_acceptance"] = "accepted" },
		"other MIC":         func(o map[string]any) { o["mdn"].(map[string]any)["content_mic_sha256"] = strings.Repeat("9", 64) },
		"other signer": func(o map[string]any) {
			o["mdn"].(map[string]any)["signer_certificate_sha256"] = strings.Repeat("9", 64)
		},
		"failed":        func(o map[string]any) { o["mdn"].(map[string]any)["disposition"] = "failed" },
		"extra field":   func(o map[string]any) { o["consumer_processing"] = "done" },
		"other message": func(o map[string]any) { o["message_id"] = "<x@files.example.net>" },
		"local time":    func(o map[string]any) { o["receiver_certificate_not_after"] = "2026-12-20T11:00:00+05:30" },
	} {
		var o map[string]any
		json.Unmarshal(d.Observation, &o)
		change(o)
		forged := *d
		forged.Observation, _ = json.Marshal(o)
		if _, err := canonicalAS1Receipt(&forged, spec); err == nil {
			t.Error("forged receipt accepted:", name)
		}
	}
}

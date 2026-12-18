package delivery

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/mail"
	"net/textproto"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/as2"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
)

func as3Contract() *AS3Definition {
	return &AS3Definition{
		Destination: secure.FTPSDestination{Address: "127.0.0.1:2121", ServerName: "ftp.partner.example", Mode: "explicit", User: "freightctl-edi",
			CAFile: "/private/partner-ca.pem", CASHA256: strings.Repeat("a", 64), PasswordFile: "/private/partner-ftp.password", PasswordSHA256: strings.Repeat("9", 64)},
		Directory: "/inbox", PartnerRoute: "freightctl", From: "FREIGHTCTL-EDI", To: "ACME-AS3",
		SignerCertificate: "/private/our-signer.der", SignerCertificateSHA256: strings.Repeat("b", 64), SignerKey: "/private/our-signer.pkcs8",
		RecipientCertificate: "/private/partner.der", RecipientCertificateSHA256: strings.Repeat("c", 64),
		ReceiptSignerCertificate: "/private/partner-receipt.der", ReceiptSignerCertificateSHA256: strings.Repeat("d", 64),
		ReceiverContract: store.AS3ReceiverContract{Schema: 1, DocumentSHA256: strings.Repeat("e", 64), Acceptance: "ftp-226-stored", Receipt: "signed-mdn-sha256-pull"}}
}

func TestAS3DefinitionRefusesLooseServersNamesReferencesAndContracts(t *testing.T) {
	if !as3Contract().ValidRequest() || as3Contract().Valid() {
		t.Fatal("a request must not carry the computed entity hash, and a stored definition must")
	}
	stored := as3Contract()
	stored.SignedEntitySHA256 = strings.Repeat("f", 64)
	if !stored.Valid() || stored.ValidRequest() {
		t.Fatal("the exact stored profile was refused or accepted as a request")
	}
	root := as3Contract()
	root.Directory = "/"
	if !root.ValidRequest() {
		t.Fatal("a partner account confined to its route folder was refused")
	}
	for name, change := range map[string]func(*AS3Definition){
		"remote address":           func(a *AS3Definition) { a.Destination.Address = "192.0.2.10:21" },
		"host name address":        func(a *AS3Definition) { a.Destination.Address = "ftp.partner.example:21" },
		"plain FTP mode":           func(a *AS3Definition) { a.Destination.Mode = "plain" },
		"unpinned CA":              func(a *AS3Definition) { a.Destination.CASHA256 = "" },
		"unpinned password":        func(a *AS3Definition) { a.Destination.PasswordSHA256 = "" },
		"relative password":        func(a *AS3Definition) { a.Destination.PasswordFile = "partner.password" },
		"no account":               func(a *AS3Definition) { a.Destination.User = "" },
		"relative folder":          func(a *AS3Definition) { a.Directory = "inbox" },
		"dotted folder":            func(a *AS3Definition) { a.Directory = "/inbox/../x" },
		"trailing slash":           func(a *AS3Definition) { a.Directory = "/inbox/" },
		"control folder":           func(a *AS3Definition) { a.Directory = "/.freightctl/x" },
		"uppercase route":          func(a *AS3Definition) { a.PartnerRoute = "Freightctl" },
		"no route":                 func(a *AS3Definition) { a.PartnerRoute = "" },
		"spaced AS3 name":          func(a *AS3Definition) { a.From = "FREIGHTCTL EDI" },
		"quoted AS3 name":          func(a *AS3Definition) { a.To = `"ACME-AS3"` },
		"long AS3 name":            func(a *AS3Definition) { a.To = strings.Repeat("A", 129) },
		"dotted key":               func(a *AS3Definition) { a.SignerKey = "/private/../our-signer.pkcs8" },
		"unpinned signer":          func(a *AS3Definition) { a.SignerCertificateSHA256 = "" },
		"short recipient pin":      func(a *AS3Definition) { a.RecipientCertificateSHA256 = "abc" },
		"uppercase receipt pin":    func(a *AS3Definition) { a.ReceiptSignerCertificateSHA256 = strings.Repeat("D", 64) },
		"unknown envelope":         func(a *AS3Definition) { a.EnvelopeProfile = "des-ede3" },
		"pushed receipt":           func(a *AS3Definition) { a.ReceiverContract.Receipt = "signed-mdn-sha256" },
		"unsigned receipt":         func(a *AS3Definition) { a.ReceiverContract.Receipt = "unsigned-mdn" },
		"acceptance as business":   func(a *AS3Definition) { a.ReceiverContract.Acceptance = "business-accepted" },
		"contract version":         func(a *AS3Definition) { a.ReceiverContract.Schema = 2 },
		"computed hash in request": func(a *AS3Definition) { a.SignedEntitySHA256 = strings.Repeat("f", 64) },
	} {
		a := as3Contract()
		change(a)
		if a.ValidRequest() {
			t.Error("admitted:", name)
		}
	}
	var missing *AS3Definition
	if missing.ValidRequest() || missing.Valid() {
		t.Fatal("a missing definition was valid")
	}
}

func TestAS3RequestCannotCarryAnotherProtocolsAuthority(t *testing.T) {
	ok := Request{Filename: "invoice-850.x12", AS3: as3Contract()}
	if _, _, err := requestDestination(ok); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*Request){
		"directory": func(r *Request) { r.Directory = "/outbox" },
		"ssh":       func(r *Request) { r.Address = "127.0.0.1:22" },
		"dav":       func(r *Request) { r.DAV = &DAVDefinition{} },
		"ftps":      func(r *Request) { r.FTPS = &FTPSDefinition{} },
		"as2":       func(r *Request) { r.AS2 = &AS2Selection{} },
		"as1":       func(r *Request) { r.AS1 = as1Contract() },
		"jetstream": func(r *Request) { r.JetStream = jetstreamContract() },
		"filename":  func(r *Request) { r.Filename = "../x" },
	} {
		r := ok
		change(&r)
		if _, _, err := requestDestination(r); err == nil {
			t.Error("AS3 request admitted", name)
		}
	}
	stored := as3Contract()
	stored.SignedEntitySHA256 = strings.Repeat("f", 64)
	for schema := 1; schema <= 7; schema++ {
		d := Definition{Schema: schema, Filename: "invoice-850.x12", AS3: stored}
		if validProtocolDefinition(&d) != (schema == 7) {
			t.Fatal("AS3 authority valid under schema", schema)
		}
	}
	as1 := as1Contract()
	as1.SignedEntitySHA256 = strings.Repeat("f", 64)
	for _, mixed := range []Definition{
		{Schema: 7, Filename: "invoice-850.x12", AS3: stored, AS1: as1},
		{Schema: 7, Filename: "invoice-850.x12", AS3: stored, FTPS: &FTPSDefinition{}},
		{Schema: 6, Filename: "invoice-850.x12", AS1: as1, AS3: stored},
	} {
		if validProtocolDefinition(&mixed) {
			t.Fatal("a schema admitted mixed AS3 authority")
		}
	}
}

// The message carries both AS3 names, a pull receipt request our own
// receiver accepts, and the binary envelope unchanged after the headers.
func TestAS3MessageNamesBothPartiesAndCarriesTheEnvelopeAsBinary(t *testing.T) {
	envelope := []byte("\x30\x82\x01\x00\r\n\x00binary DER\xff")
	spec := &Definition{Filename: "a.x12", AS3: as3Contract()}
	d := &store.Delivery{ID: "560c7064-e908-42b7-82a0-b45aa56c7828"}
	message := as3Message(d, spec, envelope, time.Date(2026, 12, 4, 6, 0, 0, 0, time.UTC))
	m, err := mail.ReadMessage(bytes.NewReader(message))
	if err != nil {
		t.Fatal(err)
	}
	for header, want := range map[string]string{
		"AS3-From": "FREIGHTCTL-EDI", "AS3-To": "ACME-AS3", "AS3-Version": "1.0",
		"Message-ID":                       "<560c7064-e908-42b7-82a0-b45aa56c7828@freightctl.as3>",
		"Date":                             "Fri, 04 Dec 2026 06:00:00 +0000",
		"Disposition-Notification-To":      "ftp://ftp.partner.example:2121/inbox",
		"Disposition-Notification-Options": as1ReceiptOption,
		"Content-Type":                     `application/pkcs7-mime; smime-type=authEnveloped-data; name="smime.p7m"`,
		"Content-Transfer-Encoding":        "binary",
	} {
		if got := m.Header[textproto.CanonicalMIMEHeaderKey(header)]; len(got) != 1 || got[0] != want {
			t.Errorf("%s: %q, want %q", header, got, want)
		}
	}
	if !bytes.HasSuffix(message, append([]byte("\r\n\r\n"), envelope...)) {
		t.Fatal("the envelope is not the exact binary body")
	}
	if !as2.SignedReceiptRequested(as1ReceiptOption) {
		t.Fatal("our receipt request is not one our own receiver accepts")
	}
	implicit := as3Contract()
	implicit.Destination.Mode = "implicit"
	implicit.EnvelopeProfile = secure.AS2EnvelopeAES256CBC
	cbc := as3Message(d, &Definition{Filename: "a.x12", AS3: implicit}, envelope, time.Now())
	if !bytes.Contains(cbc, []byte("Disposition-Notification-To: ftps://ftp.partner.example:2121/inbox\r\n")) || !bytes.Contains(cbc, []byte("smime-type=enveloped-data;")) {
		t.Fatal("implicit mode or the CBC envelope is mislabelled")
	}
	if got := as3MessagePath(d, spec); got != "/inbox/560c7064-e908-42b7-82a0-b45aa56c7828.as3" {
		t.Fatal("message path:", got)
	}
	// The receipt folder is the one a freightctl AS3 route names.
	want := "/inbox/as3-" + secure.Digest([]byte("freightctl\n<560c7064-e908-42b7-82a0-b45aa56c7828@freightctl.as3>"))[:24] + "/as3-mdn.mime"
	if got := as3ReceiptPath(d, spec); got != want {
		t.Fatal("receipt path differs from the route folder naming:", got)
	}
	confined := &Definition{Filename: "a.x12", AS3: as3Contract()}
	confined.AS3.Directory = "/"
	if got := as3ReceiptPath(d, confined); !strings.HasPrefix(got, "/as3-") || as3MessagePath(d, confined) != "/560c7064-e908-42b7-82a0-b45aa56c7828.as3" {
		t.Fatal("paths under a confined account root:", got)
	}
	effect := as3Effect(d, spec)
	if effect.Protocol != "as3-ftps" || effect.User != "freightctl-edi" || effect.FinalPath != as3MessagePath(d, spec) || effect.AS3.ReceiptPath != want ||
		effect.AS3.PasswordReferenceHash != secure.Digest([]byte("/private/partner-ftp.password")) || effect.AS3.MessageID != as3MessageID(d) {
		t.Fatal("reviewed effect differs from what Work does:", effect)
	}
}

// A receipt must come back from the partner to us: the AS3 names are
// checked before any signature work, and a receipt naming someone else is
// refused even if it were validly signed.
func TestAS3ReceiptMustNameBothPartiesReversed(t *testing.T) {
	stored := as3Contract()
	stored.SignedEntitySHA256 = strings.Repeat("f", 64)
	spec := &Definition{Filename: "a.x12", AS3: stored}
	d := &store.Delivery{ID: "560c7064-e908-42b7-82a0-b45aa56c7828"}
	for name, head := range map[string]string{
		"not reversed":   "AS3-From: FREIGHTCTL-EDI\r\nAS3-To: ACME-AS3\r\n",
		"other partner":  "AS3-From: OTHER\r\nAS3-To: FREIGHTCTL-EDI\r\n",
		"name case":      "AS3-From: acme-as3\r\nAS3-To: FREIGHTCTL-EDI\r\n",
		"two senders":    "AS3-From: ACME-AS3\r\nAS3-From: ACME-AS3\r\nAS3-To: FREIGHTCTL-EDI\r\n",
		"no AS3 headers": "",
	} {
		capture := []byte(head + "Content-Type: multipart/signed; boundary=x\r\n\r\n--x--\r\n")
		if _, err := verifyAS3Receipt(d, spec, capture, nil, time.Now()); !errors.Is(err, as2.ErrMDN) {
			t.Error("receipt names admitted:", name, err)
		}
	}
	// Reversed names pass this gate and reach signature verification, which
	// fails here for lack of a certificate.
	capture := []byte("AS3-From: ACME-AS3\r\nAS3-To: FREIGHTCTL-EDI\r\nContent-Type: multipart/signed; boundary=x\r\n\r\n--x--\r\n")
	if _, err := verifyAS3Receipt(d, spec, capture, nil, time.Now()); err == nil {
		t.Fatal("an unsigned receipt was accepted")
	}
}

func TestAS3ReceiptCanonicalizationRefusesInventedFields(t *testing.T) {
	stored := as3Contract()
	stored.SignedEntitySHA256 = strings.Repeat("f", 64)
	spec := &Definition{Filename: "a.x12", Source: store.File{Size: 10, SHA256: strings.Repeat("1", 64)}, AS3: stored}
	d := &store.Delivery{ID: "560c7064-e908-42b7-82a0-b45aa56c7828", State: "succeeded"}
	mdn := as2.VerifiedMDN{Profile: as2.DispositionProfile, Disposition: "processed", MessageIDSHA256: secure.Digest([]byte(as3MessageID(d))),
		ContentMIC: stored.SignedEntitySHA256, ContentMICStatus: "matched", SignerSHA256: stored.ReceiptSignerCertificateSHA256,
		ReportSHA256: strings.Repeat("2", 64), SignatureSHA256: strings.Repeat("3", 64), ReceiverDurability: "unknown", BusinessAcceptance: "unknown"}
	d.Observation = as3Receipt(d, spec, mdn, strings.Repeat("4", 64))
	if _, err := canonicalAS3Receipt(d, spec); err != nil {
		t.Fatal("honest receipt refused", err)
	}
	// The partner certificate's expiry the session saw is carried over
	// exactly when it has the shape of a UTC time to the second.
	withExpiry := *d
	withExpiry.Observation, _ = withAS3ReceiverNotAfter(d.Observation, "2027-03-01T12:00:00Z")
	if canonical, err := canonicalAS3Receipt(&withExpiry, spec); err != nil || string(canonical) != string(withExpiry.Observation) {
		t.Fatalf("a receipt with the partner certificate's expiry did not round trip: %s %v", canonical, err)
	}
	for name, change := range map[string]func(map[string]any){
		"business accepted": func(o map[string]any) { o["mdn"].(map[string]any)["business_acceptance"] = "accepted" },
		"other MIC":         func(o map[string]any) { o["mdn"].(map[string]any)["content_mic_sha256"] = strings.Repeat("9", 64) },
		"other signer": func(o map[string]any) {
			o["mdn"].(map[string]any)["signer_certificate_sha256"] = strings.Repeat("9", 64)
		},
		"failed":         func(o map[string]any) { o["mdn"].(map[string]any)["disposition"] = "failed" },
		"extra field":    func(o map[string]any) { o["consumer_processing"] = "done" },
		"other message":  func(o map[string]any) { o["message_id"] = "<x@freightctl.as3>" },
		"other receipt":  func(o map[string]any) { o["receipt_path"] = "/inbox/forged/as3-mdn.mime" },
		"other protocol": func(o map[string]any) { o["protocol"] = "as1-smtps" },
		"loose expiry":   func(o map[string]any) { o["receiver_certificate_not_after"] = "soon" },
		"offset expiry":  func(o map[string]any) { o["receiver_certificate_not_after"] = "2027-03-01T13:00:00+01:00" },
	} {
		var o map[string]any
		json.Unmarshal(d.Observation, &o)
		change(o)
		forged := *d
		forged.Observation, _ = json.Marshal(o)
		if _, err := canonicalAS3Receipt(&forged, spec); err == nil {
			t.Error("forged receipt accepted:", name)
		}
	}
}

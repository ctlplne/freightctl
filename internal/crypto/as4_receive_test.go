package crypto

import (
	"bytes"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"io"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/beevik/etree"
)

// A real request from stock Holodeck B2B 8.1.1 acting as the sending MSH:
// one-way push, RSA-SHA256 signature with a BinarySecurityToken, the
// attachment as application/octet-stream with the business type in the
// MimeType part property. Its signer certificate is the token in the
// header; it was valid for two days from the capture. One unsigned value
// was changed after capture: the ds:KeyInfo Id (outside every signed
// reference) is KI-holodeck-keyinfo instead of KI-<uuid>, which secret
// scanners mistake for an API key.
const holodeckContentType = `multipart/related; boundary="MIMEBoundary_f10f8a0c73ea224388e7e58946047c302abc99a3172867d9"; type="application/soap+xml"; start="<0.c10f8a0c73ea224388e7e58946047c302abc99a3172867d9@apache.org>"`

var holodeckCaptured = time.Date(2026, 12, 4, 13, 20, 0, 0, time.UTC)

func holodeckFixture(t *testing.T) ([]byte, []byte) {
	t.Helper()
	raw, err := os.ReadFile("testdata/holodeck-8.1.1-push.mime")
	if err != nil {
		t.Fatal(err)
	}
	token := regexp.MustCompile(`<wsse:BinarySecurityToken [^>]*>([A-Za-z0-9+/=]+)</wsse:BinarySecurityToken>`).FindSubmatch(raw)
	if token == nil {
		t.Fatal("fixture has no token")
	}
	cert, err := base64.StdEncoding.DecodeString(string(token[1]))
	if err != nil {
		t.Fatal(err)
	}
	return raw, cert
}

func openAndVerify(contentType string, raw, cert []byte, pin string, now time.Time) (*AS4Inbound, []byte, error) {
	request, err := OpenAS4Request(contentType, bytes.NewReader(raw))
	if err != nil {
		return nil, nil, err
	}
	m, err := VerifyAS4UserMessage(request.Envelope, request.AttachmentID, cert, pin, now)
	if err != nil {
		return nil, nil, err
	}
	payload, err := io.ReadAll(request.Attachment)
	if err != nil {
		return nil, nil, err
	}
	return m, payload, request.Finish()
}

func TestAS4ReceiveVerifiesAStockHolodeckMessage(t *testing.T) {
	raw, cert := holodeckFixture(t)
	m, payload, err := openAndVerify(holodeckContentType, raw, cert, Digest(cert), holodeckCaptured)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(payload)
	if string(payload) != "line one\r\nline two\nline three\r\n" || hex.EncodeToString(sum[:]) != m.PayloadSHA256 {
		t.Fatalf("payload %q does not match the signed digest %s", payload, m.PayloadSHA256)
	}
	want := AS4Inbound{MessageID: "2f6cf149-70ae-42e7-91bf-d3a4cb6763f4@2eba612445b8", Timestamp: "2026-12-04T13:18:31.013Z",
		From: AS4Party{ID: "urn:partner:sender", Role: "Sender"}, To: AS4Party{ID: "urn:freightctl:acme", Role: "Receiver"},
		Agreement: "urn:agreement:invoices", Service: "Invoices", ServiceType: "urn:services", Action: "Deliver", ConversationID: "conv-1",
		PayloadID: "2f6cf149-70ae-42e7-91bf-d3a4cb6763f4-286624028@2eba612445b8", PayloadMIME: "text/csv"}
	got := *m
	got.PayloadSHA256, got.References, got.EnvelopeSHA256 = "", nil, ""
	if got.MessageID != want.MessageID || got.From != want.From || got.To != want.To || got.Action != want.Action ||
		got.Timestamp != want.Timestamp || got.Agreement != want.Agreement || got.Service != want.Service || got.ServiceType != want.ServiceType ||
		got.ConversationID != want.ConversationID || got.PayloadID != want.PayloadID || got.PayloadMIME != want.PayloadMIME {
		t.Fatalf("header %+v", got)
	}
	if len(m.References) != 3 || m.References[2].URI != "cid:"+want.PayloadID || m.References[2].Digest != base64.StdEncoding.EncodeToString(sum[:]) {
		t.Fatalf("references %+v", m.References)
	}

	stranger := newAS4Identity(t, "stranger")
	for name, check := range map[string]func() error{
		"another pinned signer": func() error {
			_, _, err := openAndVerify(holodeckContentType, raw, stranger.cert, stranger.pin, holodeckCaptured)
			return err
		},
		"wrong pin": func() error {
			_, _, err := openAndVerify(holodeckContentType, raw, cert, stranger.pin, holodeckCaptured)
			return err
		},
		"expired signer": func() error {
			_, _, err := openAndVerify(holodeckContentType, raw, cert, Digest(cert), holodeckCaptured.Add(72*time.Hour))
			return err
		},
		"changed action": func() error {
			changed := bytes.Replace(raw, []byte("<eb3:Action>Deliver</eb3:Action>"), []byte("<eb3:Action>Cancel</eb3:Action>"), 1)
			_, _, err := openAndVerify(holodeckContentType, changed, cert, Digest(cert), holodeckCaptured)
			return err
		},
		"changed recipient": func() error {
			changed := bytes.Replace(raw, []byte("urn:freightctl:acme"), []byte("urn:freightctl:acmf"), 1)
			_, _, err := openAndVerify(holodeckContentType, changed, cert, Digest(cert), holodeckCaptured)
			return err
		},
		"start part mismatch": func() error {
			_, _, err := openAndVerify(strings.Replace(holodeckContentType, `start="<0.`, `start="<1.`, 1), raw, cert, Digest(cert), holodeckCaptured)
			return err
		},
		"attachment declared as text": func() error {
			changed := bytes.Replace(raw, []byte("Content-Type: application/octet-stream"), []byte("Content-Type: text/csv"), 1)
			_, _, err := openAndVerify(holodeckContentType, changed, cert, Digest(cert), holodeckCaptured)
			return err
		},
		"attachment renamed": func() error {
			changed := bytes.Replace(raw, []byte("Content-ID: <2f6cf149-70ae-42e7-91bf-d3a4cb6763f4-286624028@"), []byte("Content-ID: <2f6cf149-70ae-42e7-91bf-d3a4cb6763f4-286624029@"), 1)
			_, _, err := openAndVerify(holodeckContentType, changed, cert, Digest(cert), holodeckCaptured)
			return err
		},
		"base64 transfer encoding": func() error {
			changed := bytes.Replace(raw, []byte("Content-Transfer-Encoding: binary\r\nContent-ID: <2f6"), []byte("Content-Transfer-Encoding: base64\r\nContent-ID: <2f6"), 1)
			_, _, err := openAndVerify(holodeckContentType, changed, cert, Digest(cert), holodeckCaptured)
			return err
		},
		"second attachment": func() error {
			end := []byte("\r\n--MIMEBoundary_f10f8a0c73ea224388e7e58946047c302abc99a3172867d9--")
			extra := []byte("\r\n--MIMEBoundary_f10f8a0c73ea224388e7e58946047c302abc99a3172867d9\r\nContent-Type: application/octet-stream\r\nContent-ID: <extra@x>\r\n\r\nmore")
			changed := bytes.Replace(raw, end, append(extra, end...), 1)
			_, _, err := openAndVerify(holodeckContentType, changed, cert, Digest(cert), holodeckCaptured)
			return err
		},
		"not multipart": func() error {
			_, _, err := openAndVerify("application/soap+xml", raw, cert, Digest(cert), holodeckCaptured)
			return err
		},
	} {
		if check() == nil {
			t.Fatalf("%s: accepted", name)
		}
	}
	// A changed payload still verifies as a header, but its bytes no longer
	// have the signed digest: the caller's comparison is what refuses it.
	changed := bytes.Replace(raw, []byte("line two"), []byte("line 2!!"), 1)
	m, payload, err = openAndVerify(holodeckContentType, changed, cert, Digest(cert), holodeckCaptured)
	sum = sha256.Sum256(payload)
	if err != nil || hex.EncodeToString(sum[:]) == m.PayloadSHA256 {
		t.Fatal("a changed payload kept the signed digest", err)
	}
}

// Shapes that are correctly signed but outside the profile are refused:
// the signature proves who wrote them, not that freightctl understands them.
func TestAS4ReceiveRefusesSignedShapesOutsideTheProfile(t *testing.T) {
	sender := newAS4Identity(t, "partner")
	stranger := newAS4Identity(t, "stranger")
	payload := []byte("id,amount\n1,10\n")
	m := testAS4Message(payload)
	sum := sha256.Sum256(payload)
	sign := func(edit func(string) string) []byte {
		key, _, err := as4SigningKey(sender.cert, sender.pkcs8, sender.pin, as4TestNow)
		if err != nil {
			t.Fatal(err)
		}
		unsigned := edit(as4UnsignedEnvelope(m, sender.cert))
		envelope, _, err := as4SignEnvelope(unsigned, key, []AS4Reference{{URI: "cid:" + m.PayloadID, Digest: base64.StdEncoding.EncodeToString(sum[:])}})
		if err != nil {
			t.Fatal(err)
		}
		return envelope
	}
	verify := func(envelope []byte) error {
		_, err := VerifyAS4UserMessage(envelope, m.PayloadID, sender.cert, sender.pin, as4TestNow)
		return err
	}
	base := sign(func(s string) string { return s })
	if got, err := VerifyAS4UserMessage(base, m.PayloadID, sender.cert, sender.pin, as4TestNow); err != nil || got.PayloadSHA256 != m.PayloadSHA256 || got.PayloadMIME != "text/csv" {
		t.Fatal("the profile's own shape was refused:", err)
	}
	property := `<eb:Property name="MimeType">text/csv</eb:Property>`
	gzipProperty := `<eb:Property name="CompressionType">application/gzip</eb:Property>`
	// AS4 compression (gzip, either order) is described, not hidden.
	for _, edit := range []func(string) string{
		func(s string) string { return strings.Replace(s, property, property+gzipProperty, 1) },
		func(s string) string { return strings.Replace(s, property, gzipProperty+property, 1) },
	} {
		if got, err := VerifyAS4UserMessage(sign(edit), m.PayloadID, sender.cert, sender.pin, as4TestNow); err != nil || got.PayloadCompression != AS4Gzip || got.PayloadMIME != "text/csv" {
			t.Fatal("an AS4-compressed payload was refused or not described:", got, err)
		}
	}
	for name, edit := range map[string]func(string) string{
		"another compression type": func(s string) string {
			return strings.Replace(s, property, property+`<eb:Property name="CompressionType">application/x-bzip2</eb:Property>`, 1)
		},
		"compression without the payload's type": func(s string) string {
			return strings.Replace(s, property, gzipProperty, 1)
		},
		"compression named twice": func(s string) string {
			return strings.Replace(s, property, gzipProperty+gzipProperty, 1)
		},
		"type named twice": func(s string) string {
			return strings.Replace(s, property, property+property, 1)
		},
		"three properties": func(s string) string {
			return strings.Replace(s, property, property+gzipProperty+`<eb:Property name="Note">x</eb:Property>`, 1)
		},
		"other part property": func(s string) string {
			return strings.Replace(s, property, `<eb:Property name="CharacterSet">utf-8</eb:Property>`, 1)
		},
		"message properties": func(s string) string {
			return strings.Replace(s, `<eb:PayloadInfo>`, `<eb:MessageProperties><eb:Property name="x">y</eb:Property></eb:MessageProperties><eb:PayloadInfo>`, 1)
		},
		"reply to another message": func(s string) string {
			return strings.Replace(s, `</eb:MessageId>`, `</eb:MessageId><eb:RefToMessageId>m-0000@freightctl.invalid</eb:RefToMessageId>`, 1)
		},
		"other channel": func(s string) string {
			return strings.Replace(s, `<eb:UserMessage>`, `<eb:UserMessage mpc="urn:other">`, 1)
		},
		"typed party": func(s string) string {
			return strings.Replace(s, `<eb:PartyId>urn:freightctl:acme</eb:PartyId>`, `<eb:PartyId type="urn:t">urn:freightctl:acme</eb:PartyId>`, 1)
		},
		"two parties": func(s string) string {
			return strings.Replace(s, `<eb:PartyId>urn:freightctl:acme</eb:PartyId>`, `<eb:PartyId>urn:freightctl:acme</eb:PartyId><eb:PartyId>urn:x</eb:PartyId>`, 1)
		},
		"agreement pmode attribute": func(s string) string {
			return strings.Replace(s, `<eb:AgreementRef>`, `<eb:AgreementRef pmode="x">`, 1)
		},
		"untyped service": func(s string) string {
			return strings.Replace(s, `<eb:Service type="urn:services">`, `<eb:Service>`, 1)
		},
		"second part": func(s string) string {
			return strings.Replace(s, `</eb:PartInfo>`, `</eb:PartInfo><eb:PartInfo href="cid:other@x"/>`, 1)
		},
		"body payload": func(s string) string {
			return strings.Replace(s, `wsu:Id="freightctl-body"/>`, `wsu:Id="freightctl-body"><invoice/></S12:Body>`, 1)
		},
		"third header": func(s string) string {
			return strings.Replace(s, `</S12:Header>`, `<x:Other xmlns:x="urn:x"/></S12:Header>`, 1)
		},
		"same party both ends": func(s string) string {
			return strings.Replace(s, `urn:partner:receiver`, `urn:freightctl:acme`, 1)
		},
		"stranger token": func(s string) string {
			return strings.Replace(s, base64.StdEncoding.EncodeToString(sender.cert), base64.StdEncoding.EncodeToString(stranger.cert), 1)
		},
		"unparsable timestamp": func(s string) string {
			return strings.Replace(s, `2026-12-04T12:00:00.000Z`, `yesterday`, 1)
		},
		"overlong timestamp": func(s string) string {
			return strings.Replace(s, `2026-12-04T12:00:00.000Z`, `2026-12-04T12:00:00.000000000000000000000Z`, 1)
		},
		"unnamed part property": func(s string) string {
			return strings.Replace(s, property, `<eb:Property name="Original">text/plain</eb:Property>`, 1)
		},
		"part info names another part": func(s string) string {
			return strings.Replace(s, `<eb:PartInfo href="cid:`+m.PayloadID+`">`, `<eb:PartInfo href="cid:other@x">`, 1)
		},
		"security timestamp": func(s string) string {
			return strings.Replace(s, `<wsse:BinarySecurityToken `, `<wsu:Timestamp><wsu:Created>2026-12-04T12:00:00Z</wsu:Created></wsu:Timestamp><wsse:BinarySecurityToken `, 1)
		},
	} {
		if verify(sign(edit)) == nil {
			t.Fatalf("%s: accepted", name)
		}
	}
	// The signature itself must cover the header, the body and the
	// attachment; a valid signature over less is not enough.
	key, _, _ := as4SigningKey(sender.cert, sender.pkcs8, sender.pin, as4TestNow)
	unsignedAttachment, _, err := as4SignEnvelope(as4UnsignedEnvelope(m, sender.cert), key, nil)
	if err != nil || verify(unsignedAttachment) == nil {
		t.Fatal("a signature without the attachment reference was accepted", err)
	}
	if _, err := VerifyAS4UserMessage(base, "p-0002@freightctl.invalid", sender.cert, sender.pin, as4TestNow); err == nil {
		t.Fatal("a signature over another attachment was accepted")
	}
	// Three genuine references are not enough when the empty body is not
	// one of them (here the token is signed instead).
	refs := []AS4Reference{}
	doc, err := as4Parse(base)
	if err != nil {
		t.Fatal(err)
	}
	header := as4Only(doc.Root(), as4SOAP, "Header")
	for _, el := range []*etree.Element{as4Only(header, as4EB, "Messaging"), as4Only(as4Only(header, as4WSSE, "Security"), as4WSSE, "BinarySecurityToken")} {
		canonical, err := as4Canonical(el, "")
		if err != nil {
			t.Fatal(err)
		}
		refs = append(refs, AS4Reference{URI: "#" + el.SelectAttrValue("wsu:Id", ""), Digest: as4Digest(canonical)})
	}
	refs = append(refs, AS4Reference{URI: "cid:" + m.PayloadID, Digest: base64.StdEncoding.EncodeToString(sum[:])})
	if verify(resignAS4(t, base, key, refs)) == nil {
		t.Fatal("a signature that leaves the body out was accepted")
	}
	body, err := as4Canonical(as4Only(doc.Root(), as4SOAP, "Body"), "")
	if err != nil {
		t.Fatal(err)
	}
	if err := verify(resignAS4(t, base, key, []AS4Reference{refs[0], {URI: "#" + as4BodyID, Digest: as4Digest(body)}, refs[2]})); err != nil {
		t.Fatal("the re-signed profile shape was refused:", err)
	}
	// The signed attachment digest must be canonical base64: another
	// spelling of the same bytes could not be repeated in a receipt.
	canonical := base64.StdEncoding.EncodeToString(sum[:])
	last := strings.IndexByte("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/", canonical[42])
	spelled := canonical[:42] + string("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"[last+1]) + "="
	if raw, err := base64.StdEncoding.DecodeString(spelled); err != nil || !bytes.Equal(raw, sum[:]) {
		t.Fatal("test spelling is not the same digest", err)
	}
	other, _, err := as4SignEnvelope(as4UnsignedEnvelope(m, sender.cert), key, []AS4Reference{{URI: "cid:" + m.PayloadID, Digest: spelled}})
	if err != nil || verify(other) == nil {
		t.Fatal("a non-canonical attachment digest was accepted", err)
	}
}

// resignAS4 replaces an envelope's signed references and signature value
// with a genuine signature over refs.
func resignAS4(t *testing.T, envelope []byte, key *rsa.PrivateKey, refs []AS4Reference) []byte {
	t.Helper()
	var signedInfo strings.Builder
	signedInfo.WriteString(`<ds:SignedInfo xmlns:ds="` + as4DS + `"><ds:CanonicalizationMethod Algorithm="` + as4ExcC14N + `"/><ds:SignatureMethod Algorithm="` + as4RSASHA256 + `"/>`)
	for _, r := range refs {
		signedInfo.WriteString(as4ReferenceXML(r))
	}
	signedInfo.WriteString(`</ds:SignedInfo>`)
	si, err := as4Parse([]byte(signedInfo.String()))
	if err != nil {
		t.Fatal(err)
	}
	canonical, err := as4Canonical(si.Root(), "")
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(canonical)
	value, err := rsa.SignPKCS1v15(nil, key, crypto.SHA256, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	s := string(envelope)
	from, to := strings.Index(s, `<ds:SignedInfo`), strings.Index(s, `</ds:SignatureValue>`)
	if from < 0 || to < from {
		t.Fatal("no signature to replace")
	}
	return []byte(s[:from] + signedInfo.String() + `<ds:SignatureValue>` + base64.StdEncoding.EncodeToString(value) + s[to:])
}

func TestAS4ErrorEnvelopeIsAnErrorSignalForTheMessage(t *testing.T) {
	raw, err := AS4ErrorEnvelope("e-0001@freightctl.invalid", "2026-12-04T12:00:00.000Z", "2f6cf149@host", "EBMS:0101", "FailedAuthentication")
	if err != nil {
		t.Fatal(err)
	}
	codes, ok := as4UnsignedError(raw, "2f6cf149@host")
	if !ok || len(codes) != 1 || codes[0] != "EBMS:0101" {
		t.Fatalf("%s: %v %v", raw, codes, ok)
	}
	for _, bad := range [][5]string{
		{"e-1@other", "2026-12-04T12:00:00.000Z", "", "EBMS:0004", "Other"},
		{"e-1@freightctl.invalid", "now", "", "EBMS:0004", "Other"},
		{"e-1@freightctl.invalid", "2026-12-04T12:00:00.000Z", "<x>", "EBMS:0004", "Other"},
		{"e-1@freightctl.invalid", "2026-12-04T12:00:00.000Z", "", "0004", "Other"},
		{"e-1@freightctl.invalid", "2026-12-04T12:00:00.000Z", "", "EBMS:0004", "two words"},
	} {
		if _, err := AS4ErrorEnvelope(bad[0], bad[1], bad[2], bad[3], bad[4]); err == nil {
			t.Fatalf("accepted %v", bad)
		}
	}
}

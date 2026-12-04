package crypto

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"
)

type as4Identity struct {
	cert, pkcs8 []byte
	pin         string
}

var as4TestNow = time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)

func newAS4Identity(t *testing.T, name string) as4Identity {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: name},
		NotBefore: as4TestNow.Add(-time.Hour), NotAfter: as4TestNow.Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature,
	}
	cert, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return as4Identity{cert: cert, pkcs8: pkcs8, pin: Digest(cert)}
}

func testAS4Message(payload []byte) AS4UserMessage {
	sum := sha256.Sum256(payload)
	return AS4UserMessage{
		MessageID: "m-0001@freightctl.invalid", Timestamp: "2026-12-04T12:00:00.000Z",
		From: AS4Party{ID: "urn:freightctl:acme", Role: "Sender"}, To: AS4Party{ID: "urn:partner:receiver", Role: "Receiver"},
		Agreement: "urn:agreement:invoices", Service: "Invoices", ServiceType: "urn:services", Action: "Deliver",
		ConversationID: "conversation-1", PayloadID: "p-0001@freightctl.invalid", PayloadMIME: "text/csv",
		PayloadSHA256: hex.EncodeToString(sum[:]), PayloadSize: int64(len(payload)),
	}
}

func TestAS4PreparedMessageIsDeterministicSignedAndBoundToThePayload(t *testing.T) {
	sender := newAS4Identity(t, "sender")
	payload := []byte("id,amount\n1,10\n")
	m := testAS4Message(payload)
	p1, err := PrepareAS4UserMessage(m, sender.cert, sender.pkcs8, sender.pin, as4TestNow)
	if err != nil {
		t.Fatal(err)
	}
	p2, err := PrepareAS4UserMessage(m, sender.cert, sender.pkcs8, sender.pin, as4TestNow)
	if err != nil || !bytes.Equal(p1.Envelope, p2.Envelope) {
		t.Fatalf("a resend must be byte-identical: %v", err)
	}
	if len(p1.References) != 3 || p1.References[0].URI != "#freightctl-messaging" || p1.References[1].URI != "#freightctl-body" || p1.References[2].URI != "cid:p-0001@freightctl.invalid" {
		t.Fatalf("references %+v", p1.References)
	}
	sum := sha256.Sum256(payload)
	attachments := map[string]string{"cid:p-0001@freightctl.invalid": as4Digest(payload)}
	if want, _ := as4HexToBase64(hex.EncodeToString(sum[:])); attachments["cid:p-0001@freightctl.invalid"] != want {
		t.Fatal("attachment digest is not the payload SHA-256")
	}
	key := publicKey(t, sender.cert)
	if _, refs, err := verifyAS4Signature(p1.Envelope, key, attachments); err != nil || !as4SameReferences(refs, p1.References) {
		t.Fatalf("verify: %v", err)
	}
	// Changed payload, changed header field, other key, wrapped id.
	if _, _, err := verifyAS4Signature(p1.Envelope, key, map[string]string{"cid:p-0001@freightctl.invalid": as4Digest([]byte("other"))}); err == nil {
		t.Fatal("a changed attachment verified")
	}
	if _, _, err := verifyAS4Signature(bytes.Replace(p1.Envelope, []byte(">Deliver<"), []byte(">Delete!<"), 1), key, attachments); err == nil {
		t.Fatal("a changed action verified")
	}
	if _, _, err := verifyAS4Signature(p1.Envelope, publicKey(t, newAS4Identity(t, "other").cert), attachments); err == nil {
		t.Fatal("another key verified")
	}
	wrapped := bytes.Replace(p1.Envelope, []byte(`<S12:Body `), []byte(`<S12:Body><x xmlns:wsu="`+as4WSU+`" wsu:Id="freightctl-messaging"/></S12:Body><S12:Ignored `), 1)
	if _, _, err := verifyAS4Signature(wrapped, key, attachments); err == nil {
		t.Fatal("a duplicated wsu:Id verified")
	}
	for name, edit := range map[string][2]string{
		"sha1 digest":     {as4SHA256, "http://www.w3.org/2000/09/xmldsig#sha1"},
		"rsa-sha1":        {as4RSASHA256, "http://www.w3.org/2000/09/xmldsig#rsa-sha1"},
		"doctype":         {"<S12:Envelope", "<!DOCTYPE x><S12:Envelope"},
		"external ref":    {`URI="#freightctl-body"`, `URI="http://example.test/body"`},
		"inclusive c14n":  {`<ds:Transform Algorithm="` + as4ExcC14N, `<ds:Transform Algorithm="http://www.w3.org/TR/2001/REC-xml-c14n-20010315`},
		"no attachment":   {`cid:p-0001@freightctl.invalid"><ds:Transforms>`, `cid:p-0002@freightctl.invalid"><ds:Transforms>`},
		"second security": {`</wsse:Security>`, `</wsse:Security><wsse:Security xmlns:wsse="` + as4WSSE + `"/>`},
	} {
		if _, _, err := verifyAS4Signature(bytes.Replace(p1.Envelope, []byte(edit[0]), []byte(edit[1]), 1), key, attachments); err == nil {
			t.Errorf("%s verified", name)
		}
	}
	bad := m
	bad.MessageID = "m@example.test"
	if _, err := PrepareAS4UserMessage(bad, sender.cert, sender.pkcs8, sender.pin, as4TestNow); err == nil {
		t.Fatal("a foreign message id was signed")
	}
	if _, err := PrepareAS4UserMessage(m, sender.cert, newAS4Identity(t, "x").pkcs8, sender.pin, as4TestNow); err == nil {
		t.Fatal("a key that does not match the certificate signed")
	}
	if _, err := PrepareAS4UserMessage(m, sender.cert, sender.pkcs8, Digest([]byte("other")), as4TestNow); err == nil {
		t.Fatal("an unpinned certificate signed")
	}
}

func publicKey(t *testing.T, der []byte) *rsa.PublicKey {
	t.Helper()
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert.PublicKey.(*rsa.PublicKey)
}

func TestAS4ReceiptMustRepeatExactlyTheSignedReferences(t *testing.T) {
	sender, receiver := newAS4Identity(t, "sender"), newAS4Identity(t, "receiver")
	m := testAS4Message([]byte("payload"))
	p, err := PrepareAS4UserMessage(m, sender.cert, sender.pkcs8, sender.pin, as4TestNow)
	if err != nil {
		t.Fatal(err)
	}
	receipt := func(refTo string, refs []AS4Reference, signer as4Identity) []byte {
		t.Helper()
		r, err := SignAS4Receipt("r-0001@freightctl.invalid", "2026-12-04T12:00:01.000Z", refTo, refs, signer.cert, signer.pkcs8, signer.pin, as4TestNow)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	good := receipt(m.MessageID, p.References, receiver)
	r, err := VerifyAS4Receipt(good, m, p, receiver.cert, receiver.pin, as4TestNow)
	if err != nil || r.RefToMessageID != m.MessageID || len(r.References) != 3 || r.SHA256 != Digest(good) {
		t.Fatalf("receipt: %+v %v", r, err)
	}
	other := append([]AS4Reference(nil), p.References...)
	other[2].Digest = as4Digest([]byte("different payload"))
	for name, env := range map[string][]byte{
		"other message":     receipt("m-0002@freightctl.invalid", p.References, receiver),
		"other payload":     receipt(m.MessageID, other, receiver),
		"missing reference": receipt(m.MessageID, p.References[:2], receiver),
		"other signer":      receipt(m.MessageID, p.References, sender),
		"edited":            bytes.Replace(good, []byte("r-0001@"), []byte("r-0002@"), 1),
		"user message":      p.Envelope,
	} {
		if _, err := VerifyAS4Receipt(env, m, p, receiver.cert, receiver.pin, as4TestNow); !errors.Is(err, ErrAS4Receipt) {
			t.Errorf("%s: %v", name, err)
		}
	}
	errorSignal := []byte(`<S12:Envelope xmlns:S12="` + as4SOAP + `" xmlns:eb="` + as4EB + `"><S12:Header><eb:Messaging><eb:SignalMessage><eb:MessageInfo><eb:Timestamp>2026-12-04T12:00:01.000Z</eb:Timestamp><eb:MessageId>e@x</eb:MessageId><eb:RefToMessageId>` + m.MessageID + `</eb:RefToMessageId></eb:MessageInfo><eb:Error errorCode="EBMS:0101" severity="failure" refToMessageInError="` + m.MessageID + `"/></eb:SignalMessage></eb:Messaging></S12:Header><S12:Body/></S12:Envelope>`)
	var signal *AS4ErrorSignal
	if _, err := VerifyAS4Receipt(errorSignal, m, p, receiver.cert, receiver.pin, as4TestNow); !errors.As(err, &signal) || strings.Join(signal.Codes, ",") != "EBMS:0101" {
		t.Fatalf("error signal: %v", err)
	}
}

func TestAS4ResponseEnvelopeTakesOnlyTheSOAPRoot(t *testing.T) {
	soap := []byte("<x/>")
	if got, err := AS4ResponseEnvelope("application/soap+xml; charset=UTF-8", soap); err != nil || !bytes.Equal(got, soap) {
		t.Fatal(err)
	}
	multi := "--b\r\nContent-Type: application/soap+xml\r\n\r\n<x/>\r\n--b--\r\n"
	if got, err := AS4ResponseEnvelope(`multipart/related; boundary="b"; type="application/soap+xml"`, []byte(multi)); err != nil || string(got) != "<x/>" {
		t.Fatalf("%q %v", got, err)
	}
	extra := "--b\r\nContent-Type: application/soap+xml\r\n\r\n<x/>\r\n--b\r\nContent-Type: text/plain\r\n\r\nz\r\n--b--\r\n"
	for _, c := range [][2]string{{"text/xml", "<x/>"}, {`multipart/related; boundary="b"`, extra}, {"application/soap+xml", ""}} {
		if _, err := AS4ResponseEnvelope(c[0], []byte(c[1])); err == nil {
			t.Errorf("%s accepted", c[0])
		}
	}
}

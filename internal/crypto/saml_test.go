package crypto

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/beevik/etree"
	dsig "github.com/russellhaering/goxmldsig"
)

// samlNow is years away from the wall clock, so a verifier that consulted
// the real clock instead of the one it was given would refuse every case.
var samlNow = time.Date(2031, 6, 1, 12, 0, 0, 0, time.UTC)

type samlIdP struct {
	key  *rsa.PrivateKey
	der  []byte
	pem  []byte
	hash string
}

func newSAMLIdP(t *testing.T, notAfter time.Time) samlIdP {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "freightctl-test-idp"}, NotBefore: samlNow.Add(-time.Hour), NotAfter: notAfter}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return samlIdP{key: key, der: der, pem: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}
}

type samlParts struct {
	nameID, inResponseTo, recipient, audience, extraCondition, status string
	signatureMethod                                                   string
	// digest, when set, is the reference digest under an RSA-SHA256
	// signature (the library otherwise ties the two together).
	digest crypto.Hash
	// authnClass, when set, is the AuthnStatement's AuthnContextClassRef.
	authnClass string
	beforeSign func(assertion *etree.Element)
	afterSign  func(response, assertion *etree.Element)
}

func samlAssertionElement(p samlParts) *etree.Element {
	a := etree.NewElement("saml:Assertion")
	a.CreateAttr("xmlns:saml", samlAssertion)
	a.CreateAttr("ID", "_assertion-1")
	a.CreateAttr("Version", "2.0")
	a.CreateAttr("IssueInstant", samlNow.Format(time.RFC3339))
	a.CreateElement("saml:Issuer").SetText("https://idp.example.test/realms/freightctl")
	subject := a.CreateElement("saml:Subject")
	name := subject.CreateElement("saml:NameID")
	name.CreateAttr("Format", "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified")
	name.SetText(p.nameID)
	confirmation := subject.CreateElement("saml:SubjectConfirmation")
	confirmation.CreateAttr("Method", "urn:oasis:names:tc:SAML:2.0:cm:bearer")
	data := confirmation.CreateElement("saml:SubjectConfirmationData")
	data.CreateAttr("InResponseTo", p.inResponseTo)
	data.CreateAttr("Recipient", p.recipient)
	data.CreateAttr("NotOnOrAfter", samlNow.Add(5*time.Minute).Format(time.RFC3339))
	conditions := a.CreateElement("saml:Conditions")
	conditions.CreateAttr("NotBefore", samlNow.Add(-time.Minute).Format(time.RFC3339))
	conditions.CreateAttr("NotOnOrAfter", samlNow.Add(5*time.Minute).Format(time.RFC3339))
	conditions.CreateElement("saml:AudienceRestriction").CreateElement("saml:Audience").SetText(p.audience)
	if p.extraCondition != "" {
		conditions.CreateElement("saml:" + p.extraCondition)
	}
	authn := a.CreateElement("saml:AuthnStatement")
	authn.CreateAttr("AuthnInstant", samlNow.Format(time.RFC3339))
	if p.authnClass != "" {
		authn.CreateElement("saml:AuthnContext").CreateElement("saml:AuthnContextClassRef").SetText(p.authnClass)
	}
	attrs := a.CreateElement("saml:AttributeStatement")
	groups := attrs.CreateElement("saml:Attribute")
	groups.CreateAttr("Name", "groups")
	groups.CreateElement("saml:AttributeValue").SetText("freightctl-operators")
	groups.CreateElement("saml:AttributeValue").SetText("freightctl-auditors")
	return a
}

func (idp samlIdP) sign(t *testing.T, a *etree.Element, method string, digest crypto.Hash) *etree.Element {
	t.Helper()
	ctx, err := dsig.NewSigningContext(idp.key, [][]byte{idp.der})
	if err != nil {
		t.Fatal(err)
	}
	ctx.Canonicalizer = dsig.MakeC14N10ExclusiveCanonicalizerWithPrefixList("")
	if method != "" {
		if err = ctx.SetSignatureMethod(method); err != nil {
			t.Fatal(err)
		}
	}
	if digest != 0 {
		ctx.Hash = digest
	}
	signed, err := ctx.SignEnveloped(a)
	if err != nil {
		t.Fatal(err)
	}
	if digest != 0 {
		// Keep the reference digest, but sign SignedInfo with RSA-SHA256.
		sig := signed.SelectElement("Signature")
		info := sig.SelectElement("SignedInfo")
		info.SelectElement("SignatureMethod").CreateAttr("Algorithm", "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256")
		detached := info.Copy()
		detached.CreateAttr("xmlns:ds", dsig.Namespace)
		canonical, err := dsig.MakeC14N10ExclusiveCanonicalizerWithPrefixList("").Canonicalize(detached)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(canonical)
		value, err := rsa.SignPKCS1v15(rand.Reader, idp.key, crypto.SHA256, sum[:])
		if err != nil {
			t.Fatal(err)
		}
		sig.SelectElement("SignatureValue").SetText(base64.StdEncoding.EncodeToString(value))
	}
	// Reparse so every element has its parent set, as it would arriving
	// over the wire.
	doc := etree.NewDocument()
	doc.SetRoot(signed)
	raw, err := doc.WriteToBytes()
	if err != nil {
		t.Fatal(err)
	}
	if doc = etree.NewDocument(); doc.ReadFromBytes(raw) != nil {
		t.Fatal("reparse signed assertion")
	}
	return doc.Root()
}

func (idp samlIdP) response(t *testing.T, p samlParts) string {
	t.Helper()
	if p.nameID == "" {
		p.nameID = "ada"
	}
	if p.inResponseTo == "" {
		p.inResponseTo = "_request-1"
	}
	if p.recipient == "" {
		p.recipient = "https://freightctl.example.test/v1/saml/acs"
	}
	if p.audience == "" {
		p.audience = "https://freightctl.example.test/saml"
	}
	if p.status == "" {
		p.status = "urn:oasis:names:tc:SAML:2.0:status:Success"
	}
	doc := etree.NewDocument()
	r := doc.CreateElement("samlp:Response")
	r.CreateAttr("xmlns:samlp", samlProtocol)
	r.CreateAttr("xmlns:saml", samlAssertion)
	r.CreateAttr("ID", "_response-1")
	r.CreateAttr("Version", "2.0")
	r.CreateAttr("IssueInstant", samlNow.Format(time.RFC3339))
	r.CreateAttr("Destination", "https://freightctl.example.test/v1/saml/acs")
	r.CreateAttr("InResponseTo", "_request-1")
	r.CreateElement("saml:Issuer").SetText("https://idp.example.test/realms/freightctl")
	r.CreateElement("samlp:Status").CreateElement("samlp:StatusCode").CreateAttr("Value", p.status)
	el := samlAssertionElement(p)
	if p.beforeSign != nil {
		p.beforeSign(el)
	}
	a := idp.sign(t, el, p.signatureMethod, p.digest)
	r.AddChild(a)
	if p.afterSign != nil {
		p.afterSign(r, a)
	}
	raw, err := doc.WriteToBytes()
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(raw)
}

func TestSAMLReadsClaimsOnlyFromTheVerifiedAssertion(t *testing.T) {
	idp := newSAMLIdP(t, samlNow.Add(time.Hour))
	trust, err := NewSAMLTrust(idp.pem)
	if err != nil {
		t.Fatal(err)
	}
	got, err := trust.VerifySAMLResponse(idp.response(t, samlParts{}), samlNow)
	if err != nil {
		t.Fatal(err)
	}
	a := got.Assertion
	if !got.Success || got.Destination != "https://freightctl.example.test/v1/saml/acs" || got.InResponseTo != "_request-1" || got.Issuer != "https://idp.example.test/realms/freightctl" ||
		a.ID != "_assertion-1" || a.NameID != "ada" || a.Issuer != "https://idp.example.test/realms/freightctl" || a.InResponseTo != "_request-1" ||
		a.Recipient != "https://freightctl.example.test/v1/saml/acs" || !a.ConfirmationExpires.Equal(samlNow.Add(5*time.Minute)) || !a.NotBefore.Equal(samlNow.Add(-time.Minute)) ||
		!a.NotOnOrAfter.Equal(samlNow.Add(5*time.Minute)) || len(a.Audiences) != 1 || len(a.Audiences[0]) != 1 || a.Audiences[0][0] != "https://freightctl.example.test/saml" ||
		!a.Authenticated || strings.Join(a.Attributes["groups"], ",") != "freightctl-operators,freightctl-auditors" || !a.IssueInstant.Equal(samlNow) {
		t.Fatalf("verified assertion = %+v", got)
	}
	if len(a.AuthnContexts) != 1 || a.AuthnContexts[0] != "" {
		t.Fatalf("a statement without a context class: %q", a.AuthnContexts)
	}
	// The context class is read from the signed statement.
	gold, err := trust.VerifySAMLResponse(idp.response(t, samlParts{authnClass: "urn:example:gold"}), samlNow)
	if err != nil || len(gold.Assertion.AuthnContexts) != 1 || gold.Assertion.AuthnContexts[0] != "urn:example:gold" {
		t.Fatalf("context class: %+v %v", gold, err)
	}
	// Raising it after signing breaks the signature.
	raised := samlParts{authnClass: "urn:example:silver", afterSign: func(_, a *etree.Element) {
		a.FindElement("./AuthnStatement/AuthnContext/AuthnContextClassRef").SetText("urn:example:gold")
	}}
	if _, err = trust.VerifySAMLResponse(idp.response(t, raised), samlNow); !errors.Is(err, ErrSAMLSignature) {
		t.Fatal("a context class raised after signing was accepted", err)
	}
	// A SHA-512 reference digest under an RSA-SHA256 signature is accepted;
	// this also shows the mixed-algorithm signer below is sound.
	if _, err = trust.VerifySAMLResponse(idp.response(t, samlParts{digest: crypto.SHA512}), samlNow); err != nil {
		t.Fatal("SHA-512 digest:", err)
	}
	// Line-wrapped base64, as some IdPs post it, is the same response.
	encoded := idp.response(t, samlParts{})
	if _, err = trust.VerifySAMLResponse(encoded[:40]+"\r\n"+encoded[40:], samlNow); err != nil {
		t.Fatal(err)
	}
}

func TestSAMLRefusesForgedWrappedWeakAndMalformedResponses(t *testing.T) {
	idp := newSAMLIdP(t, samlNow.Add(time.Hour))
	other := newSAMLIdP(t, samlNow.Add(time.Hour))
	trust, err := NewSAMLTrust(idp.pem)
	if err != nil {
		t.Fatal(err)
	}
	setNameID := func(_, a *etree.Element) {
		a.FindElement("./Subject/NameID").SetText("mallory")
	}
	cases := map[string]struct {
		encoded string
		want    error
	}{
		"edited after signing":                   {idp.response(t, samlParts{afterSign: setNameID}), ErrSAMLSignature},
		"other identity provider key":            {other.response(t, samlParts{}), ErrSAMLSignature},
		"SHA-1 signature":                        {idp.response(t, samlParts{signatureMethod: dsig.RSASHA1SignatureMethod}), ErrSAMLSignature},
		"SHA-1 digest under a SHA-256 signature": {idp.response(t, samlParts{digest: crypto.SHA1}), ErrSAMLSignature},
		// The IdP signed an assertion that already carried another, valid
		// signature over a different element. Which signature covers what
		// is then ambiguous, so the assertion is refused.
		"second signature signed inside the assertion": {idp.response(t, samlParts{beforeSign: func(a *etree.Element) {
			other := etree.NewElement("saml:Issuer")
			other.CreateAttr("xmlns:saml", samlAssertion)
			other.CreateAttr("ID", "_other")
			other.SetText("x")
			nested := idp.sign(t, other, "", 0).SelectElement("Signature")
			a.FindElement("./AttributeStatement/Attribute/AttributeValue").AddChild(nested.Copy())
		}}), ErrSAMLSignature},
		"unsigned assertion": {idp.response(t, samlParts{afterSign: func(_, a *etree.Element) {
			a.RemoveChild(a.SelectElement("Signature"))
		}}), ErrSAMLSignature},
		// Wrapping: the genuine signed assertion stays, a forged unsigned one
		// is put beside it or in front of it.
		"second forged assertion": {idp.response(t, samlParts{afterSign: func(r, _ *etree.Element) {
			r.AddChild(samlAssertionElement(samlParts{nameID: "mallory", inResponseTo: "_request-1", recipient: "x", audience: "y"}))
		}}), ErrSAML},
		"genuine assertion hidden in extensions": {idp.response(t, samlParts{afterSign: func(r, a *etree.Element) {
			r.RemoveChild(a)
			r.CreateElement("samlp:Extensions").AddChild(a)
			r.AddChild(samlAssertionElement(samlParts{nameID: "mallory", inResponseTo: "_request-1", recipient: "x", audience: "y"}))
		}}), ErrSAMLSignature},
		"signature copied into an attribute value": {idp.response(t, samlParts{afterSign: func(_, a *etree.Element) {
			a.FindElement("./AttributeStatement/Attribute/AttributeValue").AddChild(a.SelectElement("Signature").Copy())
		}}), ErrSAMLSignature},
		// A comment splitting the NameID survives exclusive canonicalization
		// unchanged in meaning, so the signature still verifies; a reader of
		// the raw text would see only "ad". The response is refused outright.
		"comment inside signed name id": {idp.response(t, samlParts{afterSign: func(_, a *etree.Element) {
			name := a.FindElement("./Subject/NameID")
			name.SetText("ad")
			name.CreateComment(" x ")
			name.CreateText("a")
		}}), ErrSAML},
		"encrypted assertion": {idp.response(t, samlParts{afterSign: func(r, _ *etree.Element) {
			r.CreateElement("saml:EncryptedAssertion")
		}}), ErrSAML},
		"failed status":      {idp.response(t, samlParts{status: "urn:oasis:names:tc:SAML:2.0:status:Requester"}), ErrSAML},
		"unknown condition":  {idp.response(t, samlParts{extraCondition: "Condition"}), ErrSAML},
		"not base64":         {"%%%", ErrSAML},
		"empty":              {"", ErrSAML},
		"oversized":          {strings.Repeat("A", base64.StdEncoding.EncodedLen(SAMLMaxResponse)+68), ErrSAML},
		"document type":      {base64.StdEncoding.EncodeToString([]byte(`<!DOCTYPE r [<!ENTITY x "y">]><samlp:Response xmlns:samlp="` + samlProtocol + `" Version="2.0"/>`)), ErrSAML},
		"comment in name id": {base64.StdEncoding.EncodeToString([]byte(`<samlp:Response xmlns:samlp="` + samlProtocol + `" Version="2.0"><!-- x --></samlp:Response>`)), ErrSAML},
		"wrong root":         {base64.StdEncoding.EncodeToString([]byte(`<samlp:LogoutResponse xmlns:samlp="` + samlProtocol + `" Version="2.0"/>`)), ErrSAML},
	}
	for name, c := range cases {
		if got, err := trust.VerifySAMLResponse(c.encoded, samlNow); !errors.Is(err, c.want) || got != nil {
			t.Errorf("%s: got %+v, %v; want %v", name, got, err, c.want)
		}
	}
	// A certificate that has expired by the time of sign-in is refused even
	// though the signature itself is genuine.
	expired := newSAMLIdP(t, samlNow.Add(-time.Minute))
	expiredTrust, err := NewSAMLTrust(expired.pem)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = expiredTrust.VerifySAMLResponse(expired.response(t, samlParts{}), samlNow); !errors.Is(err, ErrSAMLSignature) {
		t.Fatalf("expired certificate: %v", err)
	}
	var none *SAMLTrust
	if _, err = none.VerifySAMLResponse(idp.response(t, samlParts{}), samlNow); !errors.Is(err, ErrSAML) {
		t.Fatal("missing trust verified a response")
	}
}

func TestSAMLTrustPinsOneStrongCertificate(t *testing.T) {
	idp := newSAMLIdP(t, samlNow.Add(time.Hour))
	if _, err := NewSAMLTrust(idp.pem); err != nil {
		t.Fatal(err)
	}
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(9), NotBefore: samlNow, NotAfter: samlNow.Add(time.Hour)}
	ecDER, err := x509.CreateCertificate(rand.Reader, template, template, &ec.PublicKey, ec)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = NewSAMLTrust(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ecDER})); err != nil {
		t.Fatal(err)
	}
	small, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	smallDER, err := x509.CreateCertificate(rand.Reader, template, template, &small.PublicKey, small)
	if err != nil {
		t.Fatal(err)
	}
	ec224, err := ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ec224DER, err := x509.CreateCertificate(rand.Reader, template, template, &ec224.PublicKey, ec224)
	if err != nil {
		t.Fatal(err)
	}
	for name, raw := range map[string][]byte{
		"empty":       nil,
		"two":         append(append([]byte{}, idp.pem...), idp.pem...),
		"private key": pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: idp.der}),
		"garbage":     pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("x")}),
		"RSA-1024":    pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: smallDER}),
		"P-224":       pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ec224DER}),
	} {
		if _, err := NewSAMLTrust(raw); !errors.Is(err, ErrSAML) {
			t.Errorf("%s accepted as a pin", name)
		}
	}
}

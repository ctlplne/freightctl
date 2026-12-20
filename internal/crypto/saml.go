package crypto

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"strings"
	"time"

	"github.com/beevik/etree"
	dsig "github.com/russellhaering/goxmldsig"
	"github.com/russellhaering/goxmldsig/etreeutils"
)

// SAML sign-in trusts one identity provider signing certificate, pinned by
// the operator. A SAML response is a sealed envelope (the Response) holding
// a signed letter (the Assertion). Only the letter's signature is trusted:
// freightctl verifies it against the pinned certificate and then reads every
// claim from the bytes the signature covers, never from the envelope or from
// anything beside the letter. That closes "signature wrapping", where an
// attacker leaves a genuine signed letter in place and adds a forged one
// that a careless reader picks up instead.
var (
	ErrSAML          = errors.New("SAML response is malformed or unsupported")
	ErrSAMLSignature = errors.New("SAML assertion signature is not valid for the pinned identity provider")
)

const (
	samlProtocol  = "urn:oasis:names:tc:SAML:2.0:protocol"
	samlAssertion = "urn:oasis:names:tc:SAML:2.0:assertion"
	samlDSig      = "http://www.w3.org/2000/09/xmldsig#"
	// SAMLMaxResponse bounds the decoded response.
	SAMLMaxResponse = 256 << 10
)

// Only SHA-2 signatures and digests: SHA-1 collisions are practical.
var (
	samlSignatureMethods = map[string]bool{
		"http://www.w3.org/2001/04/xmldsig-more#rsa-sha256":   true,
		"http://www.w3.org/2001/04/xmldsig-more#rsa-sha512":   true,
		"http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256": true,
		"http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512": true,
	}
	samlDigestMethods = map[string]bool{
		"http://www.w3.org/2001/04/xmlenc#sha256": true,
		"http://www.w3.org/2001/04/xmlenc#sha512": true,
	}
)

// SAMLTrust is the pinned identity provider signing certificate.
type SAMLTrust struct{ cert *x509.Certificate }

// NewSAMLTrust accepts exactly one PEM certificate with an RSA key of at
// least 2048 bits or an ECDSA P-256/P-384 key.
func NewSAMLTrust(raw []byte) (*SAMLTrust, error) {
	block, rest := pem.Decode(raw)
	if block == nil || block.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
		return nil, ErrSAML
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, ErrSAML
	}
	switch k := cert.PublicKey.(type) {
	case *rsa.PublicKey:
		if k.N.BitLen() < 2048 {
			return nil, ErrSAML
		}
	case *ecdsa.PublicKey:
		if k.Curve != elliptic.P256() && k.Curve != elliptic.P384() {
			return nil, ErrSAML
		}
	default:
		return nil, ErrSAML
	}
	return &SAMLTrust{cert: cert}, nil
}

// SAMLAssertion holds only values read from signed bytes.
type SAMLAssertion struct {
	ID           string
	Issuer       string
	IssueInstant time.Time
	NameID       string
	NameIDFormat string
	// Bearer subject confirmation: where and for which request the
	// assertion may be delivered, and until when.
	Recipient           string
	InResponseTo        string
	ConfirmationExpires time.Time
	NotBefore           time.Time
	NotOnOrAfter        time.Time
	// Each AudienceRestriction is a list; the assertion is meant for an SP
	// only if every list names it.
	Audiences     [][]string
	Authenticated bool
	// AuthnContexts lists, for each AuthnStatement, the authentication
	// context class the IdP states for it (its AuthnContextClassRef), "" for
	// a statement that names none.
	AuthnContexts []string
	Attributes    map[string][]string
}

// SAMLResponse carries the envelope's own fields beside the verified
// assertion. The envelope is not trusted for any decision about who signed
// in; it is checked for consistency only.
type SAMLResponse struct {
	Destination  string
	InResponseTo string
	Issuer       string
	Success      bool
	Assertion    SAMLAssertion
}

// VerifySAMLResponse decodes a base64 HTTP-POST SAMLResponse, refuses DTDs,
// encrypted or multiple assertions and weak algorithms, verifies the
// assertion's enveloped signature against the pinned certificate at now,
// and reads the assertion only from the signed bytes.
func (t *SAMLTrust) VerifySAMLResponse(encoded string, now time.Time) (*SAMLResponse, error) {
	if t == nil || len(encoded) == 0 || len(encoded) > base64.StdEncoding.EncodedLen(SAMLMaxResponse)+64 {
		return nil, ErrSAML
	}
	raw, err := base64.StdEncoding.DecodeString(strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r == ' ' || r == '\t' {
			return -1
		}
		return r
	}, encoded))
	if err != nil || len(raw) > SAMLMaxResponse || bytes.Contains(raw, []byte("<!")) {
		// "<!" opens a DTD, an entity declaration, a comment or a CDATA
		// section; none belongs in a SAML response from a conforming IdP.
		return nil, ErrSAML
	}
	doc := etree.NewDocument()
	doc.ReadSettings = etree.ReadSettings{Permissive: false}
	if err = doc.ReadFromBytes(raw); err != nil {
		return nil, ErrSAML
	}
	response := doc.Root()
	if response == nil || !samlIs(response, samlProtocol, "Response") || response.SelectAttrValue("Version", "") != "2.0" {
		return nil, ErrSAML
	}
	var assertion *etree.Element
	out := &SAMLResponse{Destination: response.SelectAttrValue("Destination", ""), InResponseTo: response.SelectAttrValue("InResponseTo", "")}
	for _, child := range response.ChildElements() {
		switch {
		case samlIs(child, samlAssertion, "Assertion"):
			if assertion != nil {
				return nil, ErrSAML
			}
			assertion = child
		case samlIs(child, samlAssertion, "EncryptedAssertion"):
			return nil, ErrSAML
		case samlIs(child, samlAssertion, "Issuer"):
			out.Issuer = strings.TrimSpace(child.Text())
		case samlIs(child, samlProtocol, "Status"):
			code := samlChild(child, samlProtocol, "StatusCode")
			out.Success = code != nil && code.SelectAttrValue("Value", "") == "urn:oasis:names:tc:SAML:2.0:status:Success"
		}
	}
	if assertion == nil || !out.Success {
		return nil, ErrSAML
	}
	// The assertion may rely on namespace prefixes declared on the
	// Response; detaching carries those declarations onto the assertion so
	// the signed bytes mean the same thing alone.
	parent, err := etreeutils.NSBuildParentContext(assertion)
	if err != nil {
		return nil, ErrSAML
	}
	if assertion, err = etreeutils.NSDetatch(parent, assertion); err != nil {
		return nil, ErrSAML
	}
	if err = samlStrongSignature(assertion); err != nil {
		return nil, err
	}
	ctx := dsig.NewDefaultValidationContext(&dsig.MemoryX509CertificateStore{Roots: []*x509.Certificate{t.cert}})
	ctx.IdAttribute = "ID"
	ctx.Clock = dsig.NewFakeClockAt(now)
	signed, err := ctx.Validate(assertion)
	if err != nil {
		return nil, ErrSAMLSignature
	}
	// From here on only the signed bytes are read.
	a, err := samlReadAssertion(signed)
	if err != nil {
		return nil, err
	}
	out.Assertion = *a
	return out, nil
}

// samlStrongSignature requires exactly one signature anywhere inside the
// assertion, as its direct child, with SHA-2 signature and digest
// algorithms.
func samlStrongSignature(assertion *etree.Element) error {
	if len(assertion.FindElements(".//Signature")) != 1 {
		return ErrSAMLSignature
	}
	var sig *etree.Element
	for _, child := range assertion.ChildElements() {
		if samlIs(child, samlDSig, "Signature") {
			if sig != nil {
				return ErrSAMLSignature
			}
			sig = child
		}
	}
	info := samlChild(sig, samlDSig, "SignedInfo")
	method := samlChild(info, samlDSig, "SignatureMethod")
	if method == nil || !samlSignatureMethods[method.SelectAttrValue("Algorithm", "")] {
		return ErrSAMLSignature
	}
	references := 0
	for _, ref := range info.ChildElements() {
		if !samlIs(ref, samlDSig, "Reference") {
			continue
		}
		references++
		digest := samlChild(ref, samlDSig, "DigestMethod")
		if digest == nil || !samlDigestMethods[digest.SelectAttrValue("Algorithm", "")] {
			return ErrSAMLSignature
		}
	}
	if references != 1 {
		return ErrSAMLSignature
	}
	return nil
}

func samlIs(el *etree.Element, space, tag string) bool {
	return el != nil && el.Tag == tag && el.NamespaceURI() == space
}

func samlChild(el *etree.Element, space, tag string) *etree.Element {
	if el == nil {
		return nil
	}
	var found *etree.Element
	for _, child := range el.ChildElements() {
		if samlIs(child, space, tag) {
			if found != nil {
				return nil
			}
			found = child
		}
	}
	return found
}

func samlTime(el *etree.Element, attr string, required bool) (time.Time, error) {
	v := el.SelectAttrValue(attr, "")
	if v == "" {
		if required {
			return time.Time{}, ErrSAML
		}
		return time.Time{}, nil
	}
	parsed, err := time.Parse(time.RFC3339Nano, v)
	if err != nil {
		return time.Time{}, ErrSAML
	}
	return parsed.UTC(), nil
}

func samlReadAssertion(a *etree.Element) (*SAMLAssertion, error) {
	if !samlIs(a, samlAssertion, "Assertion") || a.SelectAttrValue("Version", "") != "2.0" {
		return nil, ErrSAML
	}
	out := &SAMLAssertion{ID: a.SelectAttrValue("ID", ""), Attributes: map[string][]string{}}
	var err error
	if out.IssueInstant, err = samlTime(a, "IssueInstant", true); err != nil || out.ID == "" {
		return nil, ErrSAML
	}
	issuer := samlChild(a, samlAssertion, "Issuer")
	subject := samlChild(a, samlAssertion, "Subject")
	conditions := samlChild(a, samlAssertion, "Conditions")
	if issuer == nil || subject == nil || conditions == nil {
		return nil, ErrSAML
	}
	out.Issuer = strings.TrimSpace(issuer.Text())
	name := samlChild(subject, samlAssertion, "NameID")
	if name == nil {
		return nil, ErrSAML
	}
	out.NameID, out.NameIDFormat = strings.TrimSpace(name.Text()), name.SelectAttrValue("Format", "")
	// Exactly one bearer confirmation.
	confirmations := 0
	for _, c := range subject.ChildElements() {
		if !samlIs(c, samlAssertion, "SubjectConfirmation") {
			continue
		}
		confirmations++
		data := samlChild(c, samlAssertion, "SubjectConfirmationData")
		if c.SelectAttrValue("Method", "") != "urn:oasis:names:tc:SAML:2.0:cm:bearer" || data == nil {
			return nil, ErrSAML
		}
		out.Recipient, out.InResponseTo = data.SelectAttrValue("Recipient", ""), data.SelectAttrValue("InResponseTo", "")
		if out.ConfirmationExpires, err = samlTime(data, "NotOnOrAfter", true); err != nil {
			return nil, err
		}
		if data.SelectAttr("NotBefore") != nil {
			// A bearer confirmation must not carry NotBefore (SAML profiles
			// 4.1.4.2); one that does is not this profile.
			return nil, ErrSAML
		}
	}
	if confirmations != 1 {
		return nil, ErrSAML
	}
	if out.NotBefore, err = samlTime(conditions, "NotBefore", true); err != nil {
		return nil, err
	}
	if out.NotOnOrAfter, err = samlTime(conditions, "NotOnOrAfter", true); err != nil {
		return nil, err
	}
	for _, c := range conditions.ChildElements() {
		switch {
		case samlIs(c, samlAssertion, "AudienceRestriction"):
			var list []string
			for _, aud := range c.ChildElements() {
				if samlIs(aud, samlAssertion, "Audience") {
					list = append(list, strings.TrimSpace(aud.Text()))
				}
			}
			out.Audiences = append(out.Audiences, list)
		case samlIs(c, samlAssertion, "OneTimeUse"), samlIs(c, samlAssertion, "ProxyRestriction"):
		default:
			// An unknown condition must make the assertion invalid (SAML
			// core 2.5.1.2).
			return nil, ErrSAML
		}
	}
	for _, s := range a.ChildElements() {
		switch {
		case samlIs(s, samlAssertion, "AuthnStatement"):
			if _, err = samlTime(s, "AuthnInstant", true); err != nil {
				return nil, err
			}
			out.Authenticated = true
			class := ""
			if c := samlChild(s, samlAssertion, "AuthnContext"); c != nil {
				if ref := samlChild(c, samlAssertion, "AuthnContextClassRef"); ref != nil {
					class = strings.TrimSpace(ref.Text())
				}
			}
			out.AuthnContexts = append(out.AuthnContexts, class)
		case samlIs(s, samlAssertion, "AttributeStatement"):
			for _, attr := range s.ChildElements() {
				if !samlIs(attr, samlAssertion, "Attribute") {
					return nil, ErrSAML
				}
				key := attr.SelectAttrValue("Name", "")
				for _, v := range attr.ChildElements() {
					if samlIs(v, samlAssertion, "AttributeValue") {
						out.Attributes[key] = append(out.Attributes[key], strings.TrimSpace(v.Text()))
					}
				}
			}
		}
	}
	return out, nil
}

// SHA256 is the hex digest of the pinned certificate's DER bytes, compared
// with the operator's recorded pin so a swapped certificate file is refused.
func (t *SAMLTrust) SHA256() string { return Digest(t.cert.Raw) }

// NewSAMLRequestID is a fresh AuthnRequest ID: 256 random bits, prefixed so
// it is a valid XML NCName.
func NewSAMLRequestID() string { return "_" + randomURLToken() }

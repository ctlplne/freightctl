package crypto

import (
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base64"
	"time"
	"unicode/utf8"

	"github.com/beevik/etree"
)

// A UsernameToken is a second lock on a PullRequest: besides the pinned
// signature, the puller proves it knows a shared password without sending
// it. Per the WS-Security UsernameToken Profile 1.1 (digest form), the
// token carries a fresh random nonce and a creation time, and the password
// travels only as Base64(SHA-1(nonce || created || password)). ebMS 3.0
// puts it in its own wsse:Security header aimed at the "ebms" role.
const (
	as4PasswordDigest   = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-username-token-profile-1.0#PasswordDigest"
	as4EbmsRole         = "ebms"
	as4UltimateReceiver = "http://www.w3.org/2003/05/soap-envelope/role/ultimateReceiver"
	as4UsernameTokenID  = "ebms-username-token"

	// MaxAS4Username bounds a pull username; MaxAS4Password bounds the
	// shared password read from its protected reference.
	MaxAS4Username = 128
	MaxAS4Password = 1024
	// AS4UsernameTokenWindow is how far a token's creation time may lie
	// in the past; a token may be at most AS4UsernameTokenSkew ahead.
	AS4UsernameTokenWindow = 5 * time.Minute
	AS4UsernameTokenSkew   = time.Minute
)

// AS4UsernameToken is the username and shared password a puller presents
// in the ebms-role header. The password is a protected buffer owned by the
// caller.
type AS4UsernameToken struct {
	Username string
	Password []byte
}

// ValidAS4Username accepts 1..128 bytes of UTF-8 without control
// characters or markup-significant characters.
func ValidAS4Username(name string) bool {
	if name == "" || len(name) > MaxAS4Username || !utf8.ValidString(name) {
		return false
	}
	for _, r := range name {
		if r < 0x20 || r == 0x7f || r == '<' || r == '>' || r == '&' || r == '"' || r == '\'' {
			return false
		}
	}
	return true
}

func as4PasswordDigestValue(nonce []byte, created string, password []byte) []byte {
	h := sha1.New()
	h.Write(nonce)
	h.Write([]byte(created))
	h.Write(password)
	return h.Sum(nil)
}

// as4UsernameHeader builds the ebms-role wsse:Security header with a
// digest-form UsernameToken.
func as4UsernameHeader(t *AS4UsernameToken, now time.Time) (string, error) {
	if t == nil || !ValidAS4Username(t.Username) || len(t.Password) == 0 || len(t.Password) > MaxAS4Password {
		return "", ErrAS4Message
	}
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	created := now.UTC().Format("2006-01-02T15:04:05.000Z")
	digest := as4PasswordDigestValue(nonce, created, t.Password)
	return `<wsse:Security xmlns:wsse="` + as4WSSE + `" xmlns:wsu="` + as4WSU + `" S12:role="` + as4EbmsRole + `" S12:mustUnderstand="true">` +
		`<wsse:UsernameToken wsu:Id="` + as4UsernameTokenID + `"><wsse:Username>` + t.Username + `</wsse:Username>` +
		`<wsse:Password Type="` + as4PasswordDigest + `">` + base64.StdEncoding.EncodeToString(digest) + `</wsse:Password>` +
		`<wsse:Nonce EncodingType="` + as4Base64Binary + `">` + base64.StdEncoding.EncodeToString(nonce) + `</wsse:Nonce>` +
		`<wsu:Created>` + created + `</wsu:Created></wsse:UsernameToken></wsse:Security>`, nil
}

// as4SecurityFor returns the single wsse:Security header aimed at role
// ("" is the default, ultimate-receiver header), or nil when there is
// none or more than one.
func as4SecurityFor(header *etree.Element, role string) *etree.Element {
	if header == nil {
		return nil
	}
	var found *etree.Element
	for _, c := range header.ChildElements() {
		if !as4Is(c, as4WSSE, "Security") || as4SecurityRole(c) != role {
			continue
		}
		if found != nil {
			return nil
		}
		found = c
	}
	return found
}

func as4SecurityRole(security *etree.Element) string {
	role := ""
	for _, a := range security.Attr {
		if a.Key == "role" && a.NamespaceURI() == as4SOAP {
			role = a.Value
		}
	}
	if role == as4UltimateReceiver {
		return ""
	}
	return role
}

// VerifyAS4PullUsernameToken checks the ebms-role UsernameToken of a
// PullRequest whose signature was already verified: the username must
// match, the password must be in digest form over a nonce of 16 to 64
// bytes and a creation time no older than AS4UsernameTokenWindow (and no
// more than AS4UsernameTokenSkew ahead), and the digest must equal the
// one computed from the shared password. It returns the nonce (base64) so
// the caller can refuse a replay of it within the window.
func VerifyAS4PullUsernameToken(envelope []byte, username string, password []byte, now time.Time) (string, error) {
	if len(envelope) == 0 || len(envelope) > MaxAS4Inbound || !ValidAS4Username(username) || len(password) == 0 || len(password) > MaxAS4Password {
		return "", ErrAS4Message
	}
	doc, err := as4Parse(envelope)
	if err != nil {
		return "", ErrAS4Message
	}
	security := as4SecurityFor(as4Only(doc.Root(), as4SOAP, "Header"), as4EbmsRole)
	token := as4Only(security, as4WSSE, "UsernameToken")
	if token == nil || len(security.ChildElements()) != 1 || len(token.ChildElements()) != 4 {
		return "", ErrAS4Message
	}
	name, pass := as4Only(token, as4WSSE, "Username"), as4Only(token, as4WSSE, "Password")
	nonceEl, createdEl := as4Only(token, as4WSSE, "Nonce"), as4Only(token, as4WSU, "Created")
	if name == nil || pass == nil || nonceEl == nil || createdEl == nil ||
		pass.SelectAttrValue("Type", "") != as4PasswordDigest ||
		nonceEl.SelectAttrValue("EncodingType", as4Base64Binary) != as4Base64Binary {
		return "", ErrAS4Message
	}
	created := as4Text(createdEl)
	at, err := time.Parse(time.RFC3339Nano, created)
	if err != nil || at.Before(now.Add(-AS4UsernameTokenWindow)) || at.After(now.Add(AS4UsernameTokenSkew)) {
		return "", ErrAS4Message
	}
	nonce, err := base64.StdEncoding.DecodeString(as4Text(nonceEl))
	if err != nil || len(nonce) < 16 || len(nonce) > 64 {
		return "", ErrAS4Message
	}
	got, err := base64.StdEncoding.DecodeString(as4Text(pass))
	want := as4PasswordDigestValue(nonce, created, password)
	nameOK := subtle.ConstantTimeCompare([]byte(as4Text(name)), []byte(username)) == 1
	if err != nil || subtle.ConstantTimeCompare(got, want) != 1 || !nameOK {
		return "", ErrAS4Message
	}
	return base64.StdEncoding.EncodeToString(nonce), nil
}

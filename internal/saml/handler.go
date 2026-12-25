package saml

import (
	"bytes"
	"compress/flate"
	"context"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"errors"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/delegation"
	"github.com/ctlplne/freightctl/internal/store"
)

// Refusals the API turns into stable error codes.
var (
	ErrState         = errors.New("sign-in attempt expired or does not belong to this browser")
	ErrResponse      = errors.New("SAML response not accepted")
	ErrMFA           = errors.New("the identity provider did not confirm the sign-in step this workspace requires")
	ErrNoRole        = delegation.ErrNoRole
	ErrAmbiguousRole = delegation.ErrAmbiguousRole
	ErrRevoked       = delegation.ErrRevoked
)

// Unconfirmed is ErrMFA together with the classes the provider did confirm,
// one for each authentication statement. The person is told only that the
// step is missing; the operator's log names them, because they say which
// setting to look at.
type Unconfirmed struct{ AuthnContexts []string }

func (e *Unconfirmed) Error() string { return ErrMFA.Error() }
func (e *Unconfirmed) Unwrap() error { return ErrMFA }

// LoginCookie holds one sealed sign-in attempt. The response comes back as
// a cross-site form POST from the IdP, which a SameSite=Lax cookie would
// not accompany, so this cookie is SameSite=None; __Host- still makes the
// browser refuse it unless it is Secure, host-only and on path /. It carries
// only the request ID and expiry, sealed, so it is useless to anyone else.
const LoginCookie = "__Host-freightctl-saml"

const (
	loginWindow = 10 * time.Minute
	clockSkew   = 60 * time.Second
	// MaxForm bounds the ACS form body: a response of SAMLMaxResponse bytes
	// grows by a third in base64 and further when URL-encoded.
	MaxForm = 512 << 10
)

type Handler struct {
	cfg    *Config
	trust  *secure.SAMLTrust
	sealer *secure.CookieSealer
	accts  *delegation.Provisioner
	now    func() time.Time
}

// New reads the pinned IdP certificate, the manager credential and the
// cookie key. The manager credential must be an account administrator
// holding every permission a role delegates.
func New(cfg *Config, db *store.Store) (*Handler, error) {
	if cfg == nil || db == nil {
		return nil, ErrConfiguration
	}
	raw, err := os.ReadFile(cfg.IdPCertificateFile)
	if err != nil || len(raw) > 64<<10 {
		return nil, ErrConfiguration
	}
	trust, err := secure.NewSAMLTrust(raw)
	if err != nil || !secure.EqualString(trust.SHA256(), cfg.IdPCertificateSHA256) {
		return nil, ErrConfiguration
	}
	manager, err := delegation.ManagerScope(cfg.Tenant, cfg.Partner, cfg.ManagerTokenRef)
	if err != nil {
		return nil, ErrConfiguration
	}
	key, err := secure.ReadSecret(cfg.CookieKeyRef, 4096)
	if err != nil {
		return nil, ErrConfiguration
	}
	sealer, err := secure.NewCookieSealer(key.Bytes, "saml-login")
	key.Close()
	if err != nil {
		return nil, ErrConfiguration
	}
	return &Handler{cfg: cfg, trust: trust, sealer: sealer, now: time.Now,
		accts: &delegation.Provisioner{DB: db, Manager: manager, Lifetime: time.Duration(cfg.AccountLifetime) * time.Second, Kind: "saml", Source: cfg.IdPEntityID}}, nil
}

func (h *Handler) Tenant() string  { return h.cfg.Tenant }
func (h *Handler) Partner() string { return h.cfg.Partner }

// AccountID is stable per IdP, NameID and partner.
func (h *Handler) AccountID(subject string) string { return h.accts.AccountID(subject) }

type attempt struct {
	Request string `json:"r"`
	Expires int64  `json:"e"`
}

func (h *Handler) binding() string {
	return h.cfg.Tenant + "/" + h.cfg.Partner + "/" + h.cfg.SPEntityID
}

func escape(s string) string {
	var b strings.Builder
	_ = xml.EscapeText(&b, []byte(s))
	return strings.ReplaceAll(b.String(), `"`, "&#34;")
}

// Start returns the IdP URL carrying a DEFLATE-compressed AuthnRequest
// (HTTP-Redirect binding) and the sealed attempt for the login cookie.
func (h *Handler) Start() (string, string, error) {
	id := secure.NewSAMLRequestID()
	now := h.now().UTC()
	request := `<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"` +
		` ID="` + id + `" Version="2.0" IssueInstant="` + now.Format("2006-01-02T15:04:05Z") + `" Destination="` + escape(h.cfg.IdPSSOURL) +
		`" AssertionConsumerServiceURL="` + escape(h.cfg.ACSURL) + `" ProtocolBinding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST">` +
		`<saml:Issuer>` + escape(h.cfg.SPEntityID) + `</saml:Issuer>` + h.requestedContext() + `</samlp:AuthnRequest>`
	var compressed bytes.Buffer
	w, err := flate.NewWriter(&compressed, flate.BestCompression)
	if err != nil {
		return "", "", err
	}
	if _, err = w.Write([]byte(request)); err != nil {
		return "", "", err
	}
	if err = w.Close(); err != nil {
		return "", "", err
	}
	plain, _ := json.Marshal(attempt{Request: id, Expires: now.Add(loginWindow).Unix()})
	defer secure.Clear(plain)
	q := url.Values{"SAMLRequest": {base64.StdEncoding.EncodeToString(compressed.Bytes())}}
	return h.cfg.IdPSSOURL + "?" + q.Encode(), h.sealer.Seal(plain, h.binding()), nil
}

// requestedContext asks the IdP for exactly the required authentication
// context classes, after the Issuer as the AuthnRequest schema orders it.
// Asking is a request; check refuses an assertion that does not meet it.
func (h *Handler) requestedContext() string {
	if len(h.cfg.RequireAuthnContext) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString(`<samlp:RequestedAuthnContext Comparison="exact">`)
	for _, class := range h.cfg.RequireAuthnContext {
		b.WriteString(`<saml:AuthnContextClassRef>` + escape(class) + `</saml:AuthnContextClassRef>`)
	}
	b.WriteString(`</samlp:RequestedAuthnContext>`)
	return b.String()
}

// Metadata describes this service provider for the IdP's administrator:
// one POST assertion consumer, unsigned requests, signed assertions.
func (h *Handler) Metadata() []byte {
	return []byte(`<?xml version="1.0" encoding="UTF-8"?>` + "\n" +
		`<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="` + escape(h.cfg.SPEntityID) + `">` +
		`<md:SPSSODescriptor AuthnRequestsSigned="false" WantAssertionsSigned="true" protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">` +
		`<md:AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="` + escape(h.cfg.ACSURL) + `" index="0" isDefault="true"/>` +
		`</md:SPSSODescriptor></md:EntityDescriptor>` + "\n")
}

type SignIn struct {
	Credential  *secure.Secret
	Scope       store.Scope
	AccountID   string
	Subject     string
	Permissions []string
	Root        string
	Key         string
	// AuthnContext is the authentication context class the IdP stated.
	AuthnContext string
}

// Identity is what a verified, policy-checked assertion says.
type Identity struct {
	Subject string
	Email   string
	Groups  []string
	// AuthnContext is the class of the assertion's first authentication
	// statement, "" when it names none.
	AuthnContext string
}

// check applies the Web Browser SSO profile (SAML profiles 4.1.4.3) to a
// response whose assertion signature was already verified: this IdP, this
// SP, this ACS, the request this browser started, a bearer confirmation
// still in date, and an authentication statement.
func (h *Handler) check(r *secure.SAMLResponse, request string, now time.Time) (*Identity, error) {
	a := r.Assertion
	if r.Destination != h.cfg.ACSURL || r.Issuer != "" && r.Issuer != h.cfg.IdPEntityID || !secure.EqualString(r.InResponseTo, request) ||
		a.Issuer != h.cfg.IdPEntityID || !secure.EqualString(a.InResponseTo, request) || a.Recipient != h.cfg.ACSURL || !a.Authenticated {
		return nil, ErrResponse
	}
	if !now.Before(a.ConfirmationExpires.Add(clockSkew)) || now.Before(a.NotBefore.Add(-clockSkew)) || !now.Before(a.NotOnOrAfter.Add(clockSkew)) ||
		a.IssueInstant.After(now.Add(clockSkew)) || a.IssueInstant.Before(now.Add(-loginWindow-clockSkew)) {
		return nil, ErrResponse
	}
	if len(a.Audiences) == 0 {
		return nil, ErrResponse
	}
	for _, list := range a.Audiences {
		if !slices.Contains(list, h.cfg.SPEntityID) {
			return nil, ErrResponse
		}
	}
	// A transient NameID changes on every sign-in, so it cannot name a
	// stable account.
	if a.NameID == "" || len(a.NameID) > 1024 || a.NameIDFormat == "urn:oasis:names:tc:SAML:2.0:nameid-format:transient" {
		return nil, ErrResponse
	}
	id := &Identity{Subject: a.NameID, Groups: a.Attributes[h.cfg.GroupsAttribute]}
	if emails := a.Attributes[h.cfg.EmailAttribute]; len(emails) == 1 {
		id.Email = emails[0]
	}
	if len(a.AuthnContexts) > 0 {
		id.AuthnContext = a.AuthnContexts[0]
	}
	// The required step is judged on the signed statements, before any
	// account is touched: every authentication statement must name one of
	// the required classes.
	if len(h.cfg.RequireAuthnContext) > 0 {
		if len(a.AuthnContexts) == 0 {
			return nil, &Unconfirmed{}
		}
		for _, class := range a.AuthnContexts {
			if !slices.Contains(h.cfg.RequireAuthnContext, class) {
				return nil, &Unconfirmed{AuthnContexts: a.AuthnContexts}
			}
		}
	}
	return id, nil
}

// Finish completes one POST to the ACS. The sealed attempt cookie names the
// one request this browser started; the response must answer exactly it.
func (h *Handler) Finish(ctx context.Context, response, cookie string) (*SignIn, error) {
	plain, err := h.sealer.Open(cookie, h.binding())
	if err != nil {
		return nil, ErrState
	}
	var a attempt
	err = json.Unmarshal(plain, &a)
	secure.Clear(plain)
	now := h.now()
	if err != nil || now.Unix() > a.Expires || a.Request == "" {
		return nil, ErrState
	}
	verified, err := h.trust.VerifySAMLResponse(response, now)
	if err != nil {
		return nil, ErrResponse
	}
	id, err := h.check(verified, a.Request, now)
	if err != nil {
		return nil, err
	}
	// One attempt, one set of account command keys: a retried POST of the
	// same response replays rather than repeating effects.
	key := "saml:" + secure.Digest([]byte(a.Request))[:40]
	perms, root, err := delegation.Delegate(h.cfg.Roles, id.Groups)
	if err != nil {
		h.accts.Disable(ctx, id.Subject, key)
		return nil, err
	}
	credential, account, err := h.accts.Provision(ctx, id.Subject, h.accts.Label(id.Email, id.Subject), perms, root, key)
	if err != nil {
		return nil, err
	}
	return &SignIn{Credential: credential, Scope: store.Scope{Tenant: h.cfg.Tenant, Partner: h.cfg.Partner, TokenHash: secure.Digest(credential.Bytes)},
		AccountID: account, Subject: id.Subject, Permissions: perms, Root: root, Key: key, AuthnContext: id.AuthnContext}, nil
}

package oidc

// Agents, applications and systems sign in without a browser. They hand
// freightctl an access token that the customer's own identity provider
// issued to them (OAuth 2.0 client credentials) and receive a short-lived
// freightctl account credential in exchange (OAuth 2.0 token exchange,
// RFC 8693).
//
// Think of a contractor's site badge. The contractor's employer (the
// identity provider) prints a dated badge naming the contractor and the site
// it is for. At the gate, freightctl checks four things: the badge is genuine
// (the provider's signature), it is for this site (the audience), it belongs
// to a contractor the operator approved (the client), and it has not run out
// (the expiry). Then the gate hands over a visitor pass, an ordinary account
// credential. The pass opens only the doors the operator approved for that
// contractor, and it expires no later than the badge itself. When the
// employer stops printing badges for someone, their access ends when the
// last badge runs out.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/delegation"
	"github.com/ctlplne/freightctl/internal/store"
)

// ExchangePath is the RFC 8693 token exchange endpoint.
const ExchangePath = "/v1/oidc/token-exchange"

// The RFC 8693 grant and token type names the endpoint accepts.
const (
	GrantTokenExchange = "urn:ietf:params:oauth:grant-type:token-exchange"
	TokenTypeAccess    = "urn:ietf:params:oauth:token-type:access_token"
	TokenTypeJWT       = "urn:ietf:params:oauth:token-type:jwt"
)

// Token profiles say how a provider marks an access token (as opposed to an
// ID token signed with the same key) and where it names the client.
const (
	// ProfileRFC9068 is the JWT access token profile: header typ "at+jwt"
	// and a client_id claim.
	ProfileRFC9068 = "rfc9068"
	// ProfileKeycloak is Keycloak's own access token: header typ "JWT", a
	// payload typ of "Bearer" and the client in azp.
	ProfileKeycloak = "keycloak"
)

// minimumUse refuses a token that would leave a credential usable for less
// than this: by the time the agent used it, it would have expired.
const minimumUse = 5 * time.Second

// MaxSubjectToken bounds the token a caller may present.
const MaxSubjectToken = 16 << 10

var (
	ErrExchangeConfiguration = errors.New("invalid OIDC token exchange configuration")
	// ErrNotDelegated means a genuine token from an agent the operator did
	// not approve, or one missing the required scope.
	ErrNotDelegated = errors.New("this client is not an approved agent or lacks the required scope")
)

// Agent approves one provider client as a freightctl participant with the
// permissions it may use under one namespace root.
type Agent struct {
	ClientID    string   `json:"client_id"`
	Permissions []string `json:"permissions"`
	Root        string   `json:"namespace_root"`
}

// ExchangeConfig is the token exchange's trusted deployment configuration.
type ExchangeConfig struct {
	Schema  int    `json:"schema_version"`
	Tenant  string `json:"tenant"`
	Partner string `json:"partner"`
	// Issuer must equal the discovery document's issuer and every token's iss.
	Issuer       string `json:"issuer"`
	IssuerCAFile string `json:"issuer_ca_file,omitempty"`
	TokenProfile string `json:"token_profile"`
	// Audience must appear in every token's aud: the provider names
	// freightctl as the token's intended recipient.
	Audience        string  `json:"audience"`
	RequiredScope   string  `json:"required_scope"`
	ManagerTokenRef string  `json:"manager_token_reference"`
	Agents          []Agent `json:"agents"`
	// CredentialLifetime caps the exchanged credential; the token's own
	// expiry caps it further.
	CredentialLifetime int `json:"credential_lifetime_seconds,omitempty"`
}

// ParseExchangeConfig reads a strict configuration: unknown fields, a second
// document, plain-HTTP issuers and unknown permissions are refused.
func ParseExchangeConfig(r io.Reader) (*ExchangeConfig, error) {
	data, err := io.ReadAll(io.LimitReader(r, 64<<10+1))
	if err != nil || len(data) > 64<<10 {
		return nil, ErrExchangeConfiguration
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	var c ExchangeConfig
	if d.Decode(&c) != nil || d.More() {
		return nil, ErrExchangeConfiguration
	}
	if c.CredentialLifetime == 0 {
		c.CredentialLifetime = 900
	}
	issuer, err := url.Parse(c.Issuer)
	if c.Schema != 1 || !store.ValidID(c.Tenant) || !store.ValidID(c.Partner) || err != nil ||
		issuer.Scheme != "https" || issuer.Host == "" || issuer.RawQuery != "" || issuer.Fragment != "" || issuer.User != nil || strings.HasSuffix(c.Issuer, "/") ||
		(c.TokenProfile != ProfileRFC9068 && c.TokenProfile != ProfileKeycloak) ||
		!clientIDPattern.MatchString(c.Audience) || !scopePattern.MatchString(c.RequiredScope) || c.RequiredScope == "openid" ||
		c.ManagerTokenRef == "" || c.CredentialLifetime < 60 || c.CredentialLifetime > 3600 || len(c.Agents) < 1 || len(c.Agents) > 64 {
		return nil, ErrExchangeConfiguration
	}
	roles := make([]delegation.Role, len(c.Agents))
	for i, a := range c.Agents {
		if !clientIDPattern.MatchString(a.ClientID) {
			return nil, ErrExchangeConfiguration
		}
		roles[i] = delegation.Role{Group: a.ClientID, Permissions: a.Permissions, Root: a.Root}
	}
	// The same checks as group roles: unique clients, canonical roots,
	// known permissions (sorted in place).
	if delegation.ValidateRoles(roles) != nil {
		return nil, ErrExchangeConfiguration
	}
	for i := range c.Agents {
		c.Agents[i].Permissions = roles[i].Permissions
	}
	return &c, nil
}

// AccessClaims are the checked claims of a provider access token.
type AccessClaims struct {
	Subject  string
	ClientID string
	TokenID  string
	Scopes   []string
	Expires  time.Time
}

// validateAccessClaims applies RFC 9068 (or the Keycloak profile) to a
// payload whose signature was already verified. Unlike sign-in, expiry gets
// no clock-skew allowance: the credential handed out must end with the token.
func validateAccessClaims(payload []byte, typ, profile, issuer, audience string, now time.Time) (*AccessClaims, error) {
	var raw map[string]json.RawMessage
	if json.Unmarshal(payload, &raw) != nil {
		return nil, ErrToken
	}
	str := func(name string) (string, bool) {
		var s string
		v, ok := raw[name]
		if !ok || json.Unmarshal(v, &s) != nil {
			return "", false
		}
		return s, true
	}
	num := func(name string) (int64, bool) {
		var f float64
		v, ok := raw[name]
		if !ok || json.Unmarshal(v, &f) != nil || f < 0 || f > 1e11 {
			return 0, false
		}
		return int64(f), true
	}
	if iss, ok := str("iss"); !ok || iss != issuer {
		return nil, ErrToken
	}
	var aud []string
	if a, ok := str("aud"); ok {
		aud = []string{a}
	} else if v, ok := raw["aud"]; !ok || json.Unmarshal(v, &aud) != nil {
		return nil, ErrToken
	}
	if len(aud) == 0 || len(aud) > 16 || !slices.Contains(aud, audience) {
		return nil, ErrToken
	}
	exp, ok1 := num("exp")
	iat, ok2 := num("iat")
	if !ok1 || !ok2 || exp <= iat || exp-iat > 86400 || time.Unix(iat, 0).After(now.Add(clockSkew)) || !now.Before(time.Unix(exp, 0)) {
		return nil, ErrToken
	}
	if _, present := raw["nbf"]; present {
		if nbf, ok := num("nbf"); !ok || time.Unix(nbf, 0).After(now.Add(clockSkew)) {
			return nil, ErrToken
		}
	}
	// An ID token answers a person's sign-in; it is never an access token,
	// even when the same key signed it.
	if _, present := raw["nonce"]; present {
		return nil, ErrToken
	}
	clientID, hasClientID := str("client_id")
	azp, hasAZP := str("azp")
	switch profile {
	case ProfileRFC9068:
		if t := strings.ToLower(typ); (t != "at+jwt" && t != "application/at+jwt") || !hasClientID || (hasAZP && azp != clientID) {
			return nil, ErrToken
		}
	case ProfileKeycloak:
		// Keycloak marks the payload instead: "Bearer" for access tokens,
		// "ID" for ID tokens.
		if kind, ok := str("typ"); (typ != "" && typ != "JWT") || !ok || kind != "Bearer" || !hasAZP || (hasClientID && clientID != azp) {
			return nil, ErrToken
		}
		clientID = azp
	default:
		return nil, ErrToken
	}
	c := &AccessClaims{ClientID: clientID, Expires: time.Unix(exp, 0)}
	var ok bool
	printable := func(s string) bool {
		return s != "" && len(s) <= 255 && strings.IndexFunc(s, func(r rune) bool { return unicode.IsControl(r) || r == unicode.ReplacementChar }) < 0
	}
	if c.Subject, ok = str("sub"); !ok || !printable(c.Subject) {
		return nil, ErrToken
	}
	if c.TokenID, ok = str("jti"); !ok || !printable(c.TokenID) || !clientIDPattern.MatchString(c.ClientID) {
		return nil, ErrToken
	}
	if v, present := raw["scope"]; present {
		var scope string
		if json.Unmarshal(v, &scope) != nil || len(scope) > 4096 {
			return nil, ErrToken
		}
		c.Scopes = strings.Fields(scope)
		if len(c.Scopes) > 64 {
			return nil, ErrToken
		}
	}
	return c, nil
}

// Exchanger turns verified provider access tokens into delegated
// freightctl account credentials.
type Exchanger struct {
	cfg   *ExchangeConfig
	idp   *provider
	accts *delegation.Provisioner
	now   func() time.Time
}

// NewExchanger reads the protected manager credential. The manager must be
// an account administrator (admin and accounts_manage at /) holding every
// permission an agent is approved for; the account commands check that on
// each exchange.
func NewExchanger(cfg *ExchangeConfig, db *store.Store) (*Exchanger, error) {
	if cfg == nil || db == nil {
		return nil, ErrExchangeConfiguration
	}
	idp, err := newProvider(cfg.Issuer, cfg.IssuerCAFile)
	if err != nil {
		return nil, ErrExchangeConfiguration
	}
	manager, err := delegation.ManagerScope(cfg.Tenant, cfg.Partner, cfg.ManagerTokenRef)
	if err != nil {
		return nil, ErrExchangeConfiguration
	}
	return &Exchanger{cfg: cfg, idp: idp, now: time.Now,
		accts: &delegation.Provisioner{DB: db, Manager: manager, Lifetime: time.Duration(cfg.CredentialLifetime) * time.Second, Kind: "oidc-agent", Source: cfg.Issuer, Renewable: true}}, nil
}

func (e *Exchanger) Tenant() string  { return e.cfg.Tenant }
func (e *Exchanger) Partner() string { return e.cfg.Partner }

// AgentSignIn is a verified, delegated agent. Credential is a fresh account
// credential for the caller; the server keeps only its digest.
type AgentSignIn struct {
	Credential  *secure.Secret
	AccountID   string
	ClientID    string
	Permissions []string
	Root        string
	ExpiresAt   time.Time
	ExpiresIn   int
}

// Exchange verifies the provider token and provisions the agent's account.
// Each exchange renews the agent's one credential, which ends the previous
// one at once. While the operator's approval of the client is unchanged,
// renewal keeps the account's authority revision, so endpoint registrations,
// offers waiting for the agent and approvals it gave carry over; a changed
// approval updates and rotates instead, which ends them.
func (e *Exchanger) Exchange(ctx context.Context, token string) (*AgentSignIn, error) {
	if token == "" || len(token) > MaxSubjectToken {
		return nil, ErrToken
	}
	payload, err := e.idp.verify(ctx, token)
	if err != nil {
		return nil, err
	}
	now := e.now()
	claims, err := validateAccessClaims(payload, secure.JWSType(token), e.cfg.TokenProfile, e.cfg.Issuer, e.cfg.Audience, now)
	if err != nil {
		return nil, err
	}
	// A random key per exchange: a retried exchange after a lost answer
	// mints a fresh credential (ending the lost one) instead of colliding
	// with the first attempt's recorded commands.
	key := "oidc-agent:" + secure.NewID()
	i := slices.IndexFunc(e.cfg.Agents, func(a Agent) bool { return a.ClientID == claims.ClientID })
	if i < 0 || !slices.Contains(claims.Scopes, e.cfg.RequiredScope) {
		// A client the operator removed, or whose scope the provider
		// withdrew, loses its account's credential now rather than when it
		// expires.
		e.accts.Disable(ctx, claims.Subject, key)
		return nil, ErrNotDelegated
	}
	agent := e.cfg.Agents[i]
	until := now.Add(time.Duration(e.cfg.CredentialLifetime) * time.Second)
	if claims.Expires.Before(until) {
		until = claims.Expires
	}
	until = until.Truncate(time.Second)
	if until.Sub(now) < minimumUse {
		return nil, ErrToken
	}
	credential, id, err := e.accts.ProvisionUntil(ctx, claims.Subject, e.accts.Label(agent.ClientID, claims.Subject), agent.Permissions, agent.Root, key, until)
	if err != nil {
		return nil, err
	}
	return &AgentSignIn{Credential: credential, AccountID: id, ClientID: agent.ClientID, Permissions: slices.Clone(agent.Permissions), Root: agent.Root,
		ExpiresAt: until, ExpiresIn: int(until.Sub(now) / time.Second)}, nil
}

// AccountID is stable per issuer, token subject, tenant and partner.
func (e *Exchanger) AccountID(subject string) string { return e.accts.AccountID(subject) }

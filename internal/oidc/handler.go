package oidc

import (
	"context"
	"encoding/json"
	"net/url"
	"slices"
	"strings"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/delegation"
	"github.com/ctlplne/freightctl/internal/store"
)

// LoginCookie holds one sealed sign-in attempt. The __Host- prefix makes the
// browser refuse it unless it is Secure, host-only and on path /.
const LoginCookie = "__Host-freightctl-oidc"

// loginWindow bounds how long a person may spend at the IdP.
const loginWindow = 10 * time.Minute

type Handler struct {
	cfg    *Config
	idp    *provider
	sealer *secure.CookieSealer
	secret *secure.Secret
	accts  *delegation.Provisioner
	now    func() time.Time
}

// New reads the protected client secret, manager credential and cookie key.
// The manager credential must be an account administrator (admin and
// accounts_manage at /) holding every permission a role delegates; the
// account commands check that on each sign-in.
func New(cfg *Config, db *store.Store) (*Handler, error) {
	if cfg == nil || db == nil {
		return nil, ErrConfiguration
	}
	idp, err := newProvider(cfg.Issuer, cfg.IssuerCAFile)
	if err != nil {
		return nil, err
	}
	secret, err := secure.ReadSecret(cfg.ClientSecretRef, 4096)
	if err != nil || len(secret.Bytes) == 0 {
		return nil, ErrConfiguration
	}
	manager, err := delegation.ManagerScope(cfg.Tenant, cfg.Partner, cfg.ManagerTokenRef)
	if err != nil {
		secret.Close()
		return nil, ErrConfiguration
	}
	key, err := secure.ReadSecret(cfg.CookieKeyRef, 4096)
	if err != nil {
		secret.Close()
		return nil, ErrConfiguration
	}
	sealer, err := secure.NewCookieSealer(key.Bytes, "oidc-login")
	key.Close()
	if err != nil {
		secret.Close()
		return nil, ErrConfiguration
	}
	return &Handler{cfg: cfg, idp: idp, sealer: sealer, secret: secret, now: time.Now,
		accts: &delegation.Provisioner{DB: db, Manager: manager, Lifetime: time.Duration(cfg.AccountLifetime) * time.Second, Kind: "oidc", Source: cfg.Issuer}}, nil
}

func (h *Handler) Tenant() string  { return h.cfg.Tenant }
func (h *Handler) Partner() string { return h.cfg.Partner }

type attempt struct {
	State    string `json:"s"`
	Nonce    string `json:"n"`
	Verifier string `json:"v"`
	Expires  int64  `json:"e"`
}

func (h *Handler) binding() string { return h.cfg.Tenant + "/" + h.cfg.Partner + "/" + h.cfg.ClientID }

// Start begins one sign-in: it returns the IdP authorization URL and the
// sealed attempt for the login cookie.
func (h *Handler) Start(ctx context.Context) (string, string, error) {
	m, err := h.idp.metadata(ctx)
	if err != nil {
		return "", "", err
	}
	s := secure.NewOIDCLoginSecrets()
	plain, _ := json.Marshal(attempt{State: s.State, Nonce: s.Nonce, Verifier: s.Verifier, Expires: h.now().Add(loginWindow).Unix()})
	defer secure.Clear(plain)
	scopes := append([]string{"openid"}, h.cfg.ExtraScopes...)
	q := url.Values{"response_type": {"code"}, "client_id": {h.cfg.ClientID}, "redirect_uri": {h.cfg.RedirectURL},
		"scope": {strings.Join(scopes, " ")}, "state": {s.State}, "nonce": {s.Nonce},
		"code_challenge": {secure.PKCEChallenge(s.Verifier)}, "code_challenge_method": {"S256"}}
	// Asking is only a request (OpenID Connect Core 3.1.2.1 makes acr_values
	// voluntary); Finish refuses a token that does not name one of them.
	if len(h.cfg.RequireACR) > 0 {
		q.Set("acr_values", strings.Join(h.cfg.RequireACR, " "))
	}
	sep := "?"
	if strings.Contains(m.AuthorizationEndpoint, "?") {
		sep = "&"
	}
	return m.AuthorizationEndpoint + sep + q.Encode(), h.sealer.Seal(plain, h.binding()), nil
}

// SignIn is a verified, delegated person: Credential is a fresh account
// credential the caller turns into a browser session and then discards.
type SignIn struct {
	Credential  *secure.Secret
	Scope       store.Scope
	AccountID   string
	Subject     string
	Permissions []string
	Root        string
	Key         string
	// ACR and AMR are the class and methods the IdP confirmed.
	ACR string
	AMR []string
}

// Finish completes the callback: the state must match the sealed attempt
// from this browser, the code is redeemed with the PKCE verifier, the ID
// token is verified, and the person's groups are mapped to a delegated role.
func (h *Handler) Finish(ctx context.Context, query url.Values, cookie string) (*SignIn, error) {
	plain, err := h.sealer.Open(cookie, h.binding())
	if err != nil {
		return nil, ErrState
	}
	var a attempt
	err = json.Unmarshal(plain, &a)
	secure.Clear(plain)
	if err != nil || h.now().Unix() > a.Expires || !secure.EqualString(query.Get("state"), a.State) || len(query["state"]) != 1 {
		return nil, ErrState
	}
	if query.Get("error") != "" || len(query["code"]) != 1 || query.Get("code") == "" || len(query.Get("code")) > 2048 {
		return nil, ErrProvider
	}
	token, err := h.idp.exchange(ctx, h.cfg.ClientID, h.secret.Bytes, query.Get("code"), a.Verifier, h.cfg.RedirectURL)
	if err != nil {
		return nil, err
	}
	payload, err := h.idp.verify(ctx, token)
	if err != nil {
		return nil, err
	}
	claims, err := validateClaims(payload, h.cfg.Issuer, h.cfg.ClientID, a.Nonce, h.cfg.GroupsClaim, h.now())
	if err != nil {
		return nil, err
	}
	// The required step is judged before any account is touched: a person
	// who skipped it keeps whatever account they had, unchanged.
	if len(h.cfg.RequireACR) > 0 && !slices.Contains(h.cfg.RequireACR, claims.ACR) {
		return nil, &Unconfirmed{ACR: claims.ACR, AMR: claims.AMR}
	}
	for _, m := range h.cfg.RequireAMR {
		if !slices.Contains(claims.AMR, m) {
			return nil, &Unconfirmed{ACR: claims.ACR, AMR: claims.AMR}
		}
	}
	// One sign-in attempt, one set of account command keys: a retried
	// callback replays rather than repeating effects.
	key := "oidc:" + secure.Digest([]byte(a.State))[:40]
	perms, root, err := h.cfg.delegate(claims.Groups)
	if err != nil {
		h.accts.Disable(ctx, claims.Subject, key)
		return nil, err
	}
	credential, id, err := h.accts.Provision(ctx, claims.Subject, h.accts.Label(claims.Email, claims.Subject), perms, root, key)
	if err != nil {
		return nil, err
	}
	return &SignIn{Credential: credential, Scope: store.Scope{Tenant: h.cfg.Tenant, Partner: h.cfg.Partner, TokenHash: secure.Digest(credential.Bytes)},
		AccountID: id, Subject: claims.Subject, Permissions: perms, Root: root, Key: key, ACR: claims.ACR, AMR: claims.AMR}, nil
}

// AccountID is stable per issuer, subject and partner, so the same person
// always maps to the same freightctl account.
func (h *Handler) AccountID(subject string) string { return h.accts.AccountID(subject) }

package oidc

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"strings"
	"time"
	"unicode"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
	"golang.org/x/text/unicode/norm"
)

// LoginCookie holds one sealed sign-in attempt. The __Host- prefix makes the
// browser refuse it unless it is Secure, host-only and on path /.
const LoginCookie = "__Host-freightctl-oidc"

// loginWindow bounds how long a person may spend at the IdP.
const loginWindow = 10 * time.Minute

type Handler struct {
	cfg      *Config
	idp      *provider
	sealer   *secure.CookieSealer
	secret   *secure.Secret
	manager  store.Scope
	db       *store.Store
	lifetime time.Duration
	now      func() time.Time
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
	manager, err := secure.ReadSecret(cfg.ManagerTokenRef, 64)
	if err != nil || len(manager.Bytes) != 64 {
		secret.Close()
		return nil, ErrConfiguration
	}
	managerHash := secure.Digest(manager.Bytes)
	manager.Close()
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
	return &Handler{cfg: cfg, idp: idp, sealer: sealer, secret: secret, db: db, lifetime: time.Duration(cfg.AccountLifetime) * time.Second,
		manager: store.Scope{Tenant: cfg.Tenant, Partner: cfg.Partner, TokenHash: managerHash}, now: time.Now}, nil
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
	// One sign-in attempt, one set of account command keys: a retried
	// callback replays rather than repeating effects.
	key := "oidc:" + secure.Digest([]byte(a.State))[:40]
	perms, root, err := h.cfg.delegate(claims.Groups)
	if err != nil {
		h.disable(ctx, claims.Subject, key)
		return nil, err
	}
	credential, id, err := h.provision(ctx, claims, perms, root, key)
	if err != nil {
		return nil, err
	}
	return &SignIn{Credential: credential, Scope: store.Scope{Tenant: h.cfg.Tenant, Partner: h.cfg.Partner, TokenHash: secure.Digest(credential.Bytes)},
		AccountID: id, Subject: claims.Subject, Permissions: perms, Root: root, Key: key}, nil
}

// AccountID is stable per issuer, subject and partner, so the same person
// always maps to the same freightctl account.
func (h *Handler) AccountID(subject string) string {
	d := secure.Digest([]byte("freightctl.oidc.account.v1\x00" + h.cfg.Issuer + "\x00" + subject + "\x00" + h.cfg.Tenant + "\x00" + h.cfg.Partner))
	return d[:8] + "-" + d[8:12] + "-4" + d[13:16] + "-" + string("89ab"[d[16]%4]) + d[17:20] + "-" + d[20:32]
}

func (h *Handler) label(c *Claims) string {
	name := "oidc " + c.Email
	if c.Email == "" || !norm.NFC.IsNormalString(name) || strings.IndexFunc(name, unicode.IsControl) >= 0 || strings.TrimSpace(name) != name || len(name) > 128 {
		name = "oidc subject " + secure.Digest([]byte(c.Subject))[:12]
	}
	return name
}

// provision creates or refreshes the person's account with the delegated
// policy, an expiry of now plus the account lifetime, and a fresh credential.
// Rotating the credential raises the authority revision, which ends any
// earlier session of the same person.
func (h *Handler) provision(ctx context.Context, c *Claims, perms []string, root, key string) (*secure.Secret, string, error) {
	id := h.AccountID(c.Subject)
	credential, hash, err := secure.NewAccountCredential()
	if err != nil {
		return nil, "", err
	}
	expires := h.now().Add(h.lifetime).UTC().Truncate(time.Second)
	policy := &store.AccountPolicy{Label: h.label(c), Permissions: perms, Root: root, ExpiresAt: &expires}
	fail := func(err error) (*secure.Secret, string, error) {
		credential.Close()
		return nil, "", err
	}
	account, err := h.db.Account(ctx, h.manager, id)
	switch {
	case errors.Is(err, store.ErrNotFound):
		if _, err = h.db.ChangeAccount(ctx, h.manager, key+":create", store.AccountCommand{Operation: "create", ID: id, CredentialHash: hash, Policy: policy}); err != nil {
			return fail(err)
		}
	case err != nil:
		return fail(err)
	case account.State == "revoked":
		return fail(ErrRevoked)
	default:
		updated, err := h.db.ChangeAccount(ctx, h.manager, key+":update", store.AccountCommand{Operation: "update", ID: id, ExpectedRevision: account.Revision, Policy: policy})
		if err != nil {
			return fail(err)
		}
		if _, err = h.db.ChangeAccount(ctx, h.manager, key+":rotate", store.AccountCommand{Operation: "rotate", ID: id, ExpectedRevision: updated.Account.Revision, CredentialHash: hash}); err != nil {
			return fail(err)
		}
	}
	return credential, id, nil
}

// disable rotates an existing account to a credential nobody holds when the
// person no longer has a delegated role: the sign-in is refused and any open
// session ends at its next request. Re-adding the group restores access at
// the next sign-in.
func (h *Handler) disable(ctx context.Context, subject, key string) {
	account, err := h.db.Account(ctx, h.manager, h.AccountID(subject))
	if err != nil || account.State != "active" {
		return
	}
	nobody, hash, err := secure.NewAccountCredential()
	if err != nil {
		return
	}
	nobody.Close()
	_, _ = h.db.ChangeAccount(ctx, h.manager, key+":disable", store.AccountCommand{Operation: "rotate", ID: account.ID, ExpectedRevision: account.Revision, CredentialHash: hash})
}

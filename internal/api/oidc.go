package api

import (
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/oidc"
	"github.com/ctlplne/freightctl/internal/store"
)

// OIDC sign-in is two unauthenticated hops. Start sends the browser to the
// identity provider with a sealed, short-lived attempt cookie (state, nonce,
// PKCE verifier). The callback proves the browser that returns is the one
// that left, redeems the code, verifies the ID token and maps groups to a
// delegated account, then sets the same browser session cookie a credential
// login would. The attempt cookie is SameSite=Lax because the return trip is
// a top-level navigation from the IdP; the session cookie stays Strict.

func clearOIDCCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{Name: oidc.LoginCookie, Value: "", Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: -1, Expires: time.Unix(1, 0).UTC()})
}

func (s *Server) oidcStart(w http.ResponseWriter, r *http.Request) {
	if s.oidc == nil {
		fail(w, 404, "oidc_not_configured")
		return
	}
	if !noBrowserBody(w, r) {
		fail(w, 400, "invalid_oidc_request")
		return
	}
	target, sealed, err := s.oidc.Start(r.Context())
	if err != nil {
		s.oidcFailure(w, r, err)
		return
	}
	http.SetCookie(w, &http.Cookie{Name: oidc.LoginCookie, Value: sealed, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: 600})
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, target, http.StatusFound)
}

func (s *Server) oidcCallback(w http.ResponseWriter, r *http.Request) {
	if s.oidc == nil {
		fail(w, 404, "oidc_not_configured")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	// One attempt, one callback: the attempt cookie is cleared whatever the
	// outcome, so a replayed callback URL finds nothing to finish.
	clearOIDCCookie(w)
	cookie, err := r.Cookie(oidc.LoginCookie)
	if err != nil || !noBrowserBody(w, r) {
		s.oidcFailure(w, r, oidc.ErrState)
		return
	}
	signIn, err := s.oidc.Finish(r.Context(), r.URL.Query(), cookie.Value)
	if err != nil {
		s.oidcFailure(w, r, err)
		return
	}
	defer signIn.Credential.Close()
	tenant, partner := s.oidc.Tenant(), s.oidc.Partner()
	if _, _, _, err := s.delegatedSession(w, r, tenant, partner, signIn.Credential, signIn.Scope, signIn.Key); err != nil {
		code, reason := errorStatus(err)
		refuseSignIn(w, r, code, reason)
		return
	}
	s.log.InfoContext(r.Context(), "oidc_sign_in", "tenant", tenant, "partner", partner, "account", signIn.AccountID, "permissions", len(signIn.Permissions), "acr", signIn.ACR, "amr", signIn.AMR)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// delegatedSession turns a freshly provisioned account credential into a
// browser session and sets the same Strict session cookie a credential login
// sets. The credential itself is never returned to the browser.
func (s *Server) delegatedSession(w http.ResponseWriter, r *http.Request, tenant, partner string, credential *secure.Secret, scope store.Scope, key string) (*store.BrowserSession, *store.Identity, string, error) {
	token, err := secure.BrowserSessionToken(credential.Bytes, tenant, partner, key)
	if err != nil {
		return nil, nil, "", store.ErrUnauthorized
	}
	defer token.Close()
	session, identity, now, err := s.Service.DB.CreateBrowserSessionMFA(r.Context(), scope, key, secure.Digest(token.Bytes), s.BrowserSessionLifetime, store.MFAProof{Key: s.mfaKey})
	if err != nil {
		return nil, nil, "", err
	}
	if session.State != "active" || !now.Before(session.ExpiresAt) {
		clearBrowserCookie(w)
		return nil, nil, "", store.ErrUnauthorized
	}
	csrf, err := secure.BrowserCSRFToken(token.Bytes)
	if err != nil {
		return nil, nil, "", err
	}
	defer csrf.Close()
	http.SetCookie(w, &http.Cookie{Name: browserCookieName, Value: tenant + "." + partner + "." + string(token.Bytes), Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode, Expires: session.ExpiresAt.UTC(), MaxAge: max(1, int(session.ExpiresAt.Sub(now)/time.Second))})
	return session, identity, string(csrf.Bytes), nil
}

func (s *Server) oidcFailure(w http.ResponseWriter, r *http.Request, err error) {
	code, reason := 0, ""
	switch {
	case errors.Is(err, oidc.ErrState):
		code, reason = 400, "oidc_state_invalid"
	case errors.Is(err, oidc.ErrProvider):
		code, reason = 502, "oidc_provider_unavailable"
	case errors.Is(err, oidc.ErrToken):
		code, reason = 401, "oidc_token_rejected"
	case errors.Is(err, oidc.ErrMFA):
		code, reason = 403, "oidc_mfa_required"
	case errors.Is(err, oidc.ErrNoRole), errors.Is(err, oidc.ErrAmbiguousRole):
		code, reason = 403, "oidc_no_delegated_role"
	case errors.Is(err, oidc.ErrRevoked):
		code, reason = 403, "account_revoked"
	default:
		code, reason = errorStatus(err)
	}
	line := []any{"reason", reason}
	if short := (*oidc.Unconfirmed)(nil); errors.As(err, &short) {
		line = append(line, "acr", short.ACR, "amr", short.AMR)
	}
	s.log.WarnContext(r.Context(), "oidc_sign_in_refused", line...)
	refuseSignIn(w, r, code, reason)
}

// tokenExchangeAnswer is the RFC 8693 token exchange answer: the agent's
// freightctl credential and what it may do. Fields keep the earlier map's
// key order, so the bytes are unchanged.
type tokenExchangeAnswer struct {
	AccessToken     string   `json:"access_token"`
	AccountID       string   `json:"account_id"`
	ClientID        string   `json:"client_id"`
	ExpiresAt       string   `json:"expires_at"`
	ExpiresIn       int      `json:"expires_in"`
	IssuedTokenType string   `json:"issued_token_type"`
	NamespaceRoot   string   `json:"namespace_root"`
	Partner         string   `json:"partner"`
	Permissions     []string `json:"permissions"`
	Tenant          string   `json:"tenant"`
	TokenType       string   `json:"token_type"`
}

// oidcTokenExchange is the agent sign-in: an RFC 8693 token exchange in
// which the subject token, an access token the customer's identity provider
// issued to the agent, is the only authority. The answer is an ordinary
// account credential for the API, CLI and MCP tools, delegated by the
// operator's approval of that client and ending no later than the token.
// Nothing is cached: the answer carries a credential.
func (s *Server) oidcTokenExchange(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	if s.oidcExchange == nil {
		fail(w, 404, "oidc_token_exchange_not_configured")
		return
	}
	form, ok := tokenExchangeForm(w, r)
	if !ok {
		fail(w, 400, "invalid_token_exchange_request")
		return
	}
	if !turnOf(r).Join(r.Context(), s.exchangeSlots, turnWait) {
		fail(w, 503, "oidc_token_exchange_busy")
		return
	}
	signIn, err := s.oidcExchange.Exchange(r.Context(), form.Get("subject_token"))
	if err != nil {
		s.oidcExchangeFailure(w, r, err)
		return
	}
	defer signIn.Credential.Close()
	tenant, partner := s.oidcExchange.Tenant(), s.oidcExchange.Partner()
	s.log.InfoContext(r.Context(), "oidc_token_exchange", "tenant", tenant, "partner", partner, "account", signIn.AccountID, "client", signIn.ClientID, "permissions", len(signIn.Permissions), "expires_in", signIn.ExpiresIn)
	respond(w, 200, tokenExchangeAnswer{AccessToken: string(signIn.Credential.Bytes), AccountID: signIn.AccountID, ClientID: signIn.ClientID,
		ExpiresAt: signIn.ExpiresAt.UTC().Format(time.RFC3339), ExpiresIn: signIn.ExpiresIn, IssuedTokenType: oidc.TokenTypeAccess, NamespaceRoot: signIn.Root,
		Partner: partner, Permissions: signIn.Permissions, Tenant: tenant, TokenType: "Bearer"})
}

// tokenExchangeForm reads a bounded application/x-www-form-urlencoded body
// holding exactly the RFC 8693 parameters freightctl supports, each once.
// An Authorization header is refused: the subject token is the only
// credential, so no second identity can ride along.
func tokenExchangeForm(w http.ResponseWriter, r *http.Request) (url.Values, bool) {
	media, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/x-www-form-urlencoded" || r.Header.Get("Authorization") != "" || r.URL.RawQuery != "" {
		return nil, false
	}
	for k, v := range params {
		if k != "charset" || !strings.EqualFold(v, "utf-8") {
			return nil, false
		}
	}
	r.Body = http.MaxBytesReader(w, r.Body, oidc.MaxSubjectToken+1024)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		return nil, false
	}
	form, err := url.ParseQuery(string(body))
	if err != nil {
		return nil, false
	}
	for k, v := range form {
		switch k {
		case "grant_type", "subject_token", "subject_token_type", "requested_token_type":
		default: // actor_token, audience, resource, scope: not offered
			return nil, false
		}
		if len(v) != 1 {
			return nil, false
		}
	}
	tokenType, requested := form.Get("subject_token_type"), form["requested_token_type"]
	return form, form.Get("grant_type") == oidc.GrantTokenExchange && form.Get("subject_token") != "" &&
		(tokenType == oidc.TokenTypeAccess || tokenType == oidc.TokenTypeJWT) && (requested == nil || requested[0] == oidc.TokenTypeAccess)
}

func (s *Server) oidcExchangeFailure(w http.ResponseWriter, r *http.Request, err error) {
	code, reason := 0, ""
	switch {
	case errors.Is(err, oidc.ErrToken):
		code, reason = 401, "oidc_token_exchange_token_rejected"
	case errors.Is(err, oidc.ErrProvider):
		code, reason = 502, "oidc_provider_unavailable"
	case errors.Is(err, oidc.ErrNotDelegated):
		code, reason = 403, "oidc_token_exchange_not_delegated"
	case errors.Is(err, oidc.ErrRevoked):
		code, reason = 403, "account_revoked"
	default:
		code, reason = errorStatus(err)
	}
	s.log.WarnContext(r.Context(), "oidc_token_exchange_refused", "reason", reason)
	fail(w, code, reason)
}

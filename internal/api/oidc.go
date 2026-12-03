package api

import (
	"errors"
	"net/http"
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
		failure(w, err)
		return
	}
	s.log.InfoContext(r.Context(), "oidc_sign_in", "tenant", tenant, "partner", partner, "account", signIn.AccountID, "permissions", len(signIn.Permissions))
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
	case errors.Is(err, oidc.ErrNoRole), errors.Is(err, oidc.ErrAmbiguousRole):
		code, reason = 403, "oidc_no_delegated_role"
	case errors.Is(err, oidc.ErrRevoked):
		code, reason = 403, "account_revoked"
	default:
		code, reason = errorStatus(err)
	}
	s.log.WarnContext(r.Context(), "oidc_sign_in_refused", "reason", reason)
	fail(w, code, reason)
}

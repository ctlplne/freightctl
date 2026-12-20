package api

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/store"
)

const browserCookieName = "__Host-freightctl-session"

type browserContextKey struct{}
type browserProof struct {
	Scope   store.Scope
	Session *store.BrowserSession
	CSRF    string
}

func sameBrowserOrigin(r *http.Request, mutation bool) bool {
	origin := r.Header.Get("Origin")
	if origin != "" && origin != "https://"+r.Host {
		return false
	}
	if mutation && origin == "" {
		return false
	}
	site := r.Header.Get("Sec-Fetch-Site")
	return site == "" || site == "same-origin" || site == "none"
}

func browserCookie(r *http.Request) (tenant, partner string, token *secure.Secret, err error) {
	var value string
	count := 0
	for _, cookie := range r.Cookies() {
		if cookie.Name == browserCookieName {
			count++
			if count > 1 {
				return "", "", nil, store.ErrUnauthorized
			}
			value = cookie.Value
		}
	}
	parts := strings.Split(value, ".")
	if len(parts) != 3 || !store.ValidID(parts[0]) || !store.ValidID(parts[1]) || len(parts[2]) != 64 {
		return "", "", nil, store.ErrUnauthorized
	}
	for _, c := range parts[2] {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return "", "", nil, store.ErrUnauthorized
		}
	}
	token = secure.ProtectBytes([]byte(parts[2]))
	return parts[0], parts[1], token, nil
}

func clearBrowserCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{Name: browserCookieName, Value: "", Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode, MaxAge: -1, Expires: time.Unix(1, 0).UTC()})
}

func noBrowserBody(w http.ResponseWriter, r *http.Request) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 1)
	b, err := io.ReadAll(r.Body)
	return err == nil && len(b) == 0
}

func (s *Server) authenticateBrowser(w http.ResponseWriter, r *http.Request) (*http.Request, bool) {
	// Explicit bearer authentication never falls back to a different cookie
	// identity, including when the supplied bearer value is malformed.
	if r.Header.Get("Authorization") != "" || !strings.HasPrefix(r.URL.Path, "/v1/") {
		return r, true
	}
	if r.URL.Path == "/v1/browser/logout" {
		return r, true
	}
	// OIDC sign-in takes no session: the sealed attempt cookie and the IdP's
	// signed ID token are its only authority, and the callback arrives as a
	// cross-site navigation from the IdP.
	if strings.HasPrefix(r.URL.Path, "/v1/oidc/") {
		return r, true
	}
	// SAML sign-in likewise: the sealed attempt cookie and the IdP's signed
	// assertion are its only authority, and the response arrives as a
	// cross-site form POST from the IdP.
	if strings.HasPrefix(r.URL.Path, "/v1/saml/") {
		return r, true
	}
	// Directory sign-in checks its own origin and takes no session: the
	// directory's password check is its authority.
	if r.URL.Path == "/v1/ldap/sign-in" {
		return r, true
	}
	// The list of ways in is the same for everyone and names no one, so a
	// current or stale session cookie neither changes nor blocks it: a page
	// still holding a revoked session's cookie must keep its sign-in
	// buttons, and a signed-in page may ask whether passkeys are offered.
	if r.Method == http.MethodGet && r.URL.Path == "/v1/sign-in/methods" {
		return r, true
	}
	// Share-link routes take no session: the link secret is their only
	// authority, so a recipient who is also signed in is not asked for CSRF.
	if sharedPath(r.URL.Path) {
		return r, true
	}
	_, err := r.Cookie(browserCookieName)
	if err != nil {
		return r, true
	}
	mutation := r.Method != http.MethodGet && r.Method != http.MethodHead
	if !sameBrowserOrigin(r, mutation) {
		fail(w, 403, "browser_origin_denied")
		return r, false
	}
	tenant, partner, token, err := browserCookie(r)
	if err != nil {
		requestFailure(w, r, err)
		return r, false
	}
	defer token.Close()
	csrf, err := secure.BrowserCSRFToken(token.Bytes)
	if err != nil {
		requestFailure(w, r, err)
		return r, false
	}
	defer csrf.Close()
	if mutation && !secure.EqualToken(csrf.Bytes, []byte(r.Header.Get("X-CSRF-Token"))) {
		fail(w, 403, "csrf_required")
		return r, false
	}
	if r.URL.Path != "/v1/browser/session" && !strings.HasPrefix(r.URL.Path, "/v1/tenants/"+tenant+"/partners/"+partner+"/") {
		requestFailure(w, r, store.ErrUnauthorized)
		return r, false
	}
	scope, session, err := s.Service.DB.BrowserScope(r.Context(), tenant, partner, secure.Digest(token.Bytes))
	if err != nil {
		requestFailure(w, r, err)
		return r, false
	}
	proof := browserProof{Scope: scope, Session: session, CSRF: string(csrf.Bytes)}
	return r.WithContext(context.WithValue(r.Context(), browserContextKey{}, proof)), true
}

// browserSessionAnswer answers every sign-in and session read: the CSRF
// token to send with each change, who signed in, the upload bounds the
// browser must keep to, whether this repeated an earlier sign-in, and the
// session. Fields keep the JSON key order the map they replaced produced, so
// the bytes on the wire are unchanged (TestBrowserAnswersEncodeAsBefore).
type browserSessionAnswer struct {
	CSRFToken string              `json:"csrf_token"`
	Identity  *store.Identity     `json:"identity"`
	Limits    browserUploadLimits `json:"limits"`
	Replayed  bool                `json:"replayed"`
	Session   browserSessionState `json:"session"`
}

// browserUploadLimits are the largest file, the chunk bounds and the most
// chunks one upload session takes.
type browserUploadLimits struct {
	MaxChunkBytes   int64 `json:"max_chunk_bytes"`
	MaxFileBytes    int64 `json:"max_file_bytes"`
	MaxUploadChunks int   `json:"max_upload_chunks"`
	MinChunkBytes   int64 `json:"min_chunk_bytes"`
}

// browserSessionState is the session's ID, expiry and state.
type browserSessionState struct {
	ExpiresAt time.Time `json:"expires_at"`
	ID        string    `json:"id"`
	State     string    `json:"state"`
}

func (s *Server) browserResponse(w http.ResponseWriter, r *http.Request, session *store.BrowserSession, identity *store.Identity, csrf string) {
	respond(w, 200, browserSessionAnswer{CSRFToken: csrf, Identity: identity, Replayed: session.Replayed,
		Limits:  browserUploadLimits{MaxChunkBytes: custody.MaxUploadChunk, MaxFileBytes: s.Service.MaxFile, MaxUploadChunks: 4096, MinChunkBytes: custody.MinUploadChunk},
		Session: browserSessionState{ExpiresAt: session.ExpiresAt.UTC(), ID: session.ID, State: session.State}})
}

func (s *Server) createBrowserSession(w http.ResponseWriter, r *http.Request) {
	if !sameBrowserOrigin(r, false) || !noBrowserBody(w, r) || !store.ValidBrowserOperationKey(r.Header.Get("Idempotency-Key")) {
		fail(w, 400, "invalid_browser_session_request")
		return
	}
	// Only the long-lived enrolled credential can create a short-lived session.
	if r.Header.Get("Authorization") == "" {
		failure(w, store.ErrUnauthorized)
		return
	}
	scope, err := scope(r)
	if err != nil {
		failure(w, err)
		return
	}
	credential := secure.ProtectBytes([]byte(r.Header.Get("Authorization")[7:]))
	defer credential.Close()
	token, err := secure.BrowserSessionToken(credential.Bytes, scope.Tenant, scope.Partner, r.Header.Get("Idempotency-Key"))
	if err != nil {
		failure(w, store.ErrUnauthorized)
		return
	}
	defer token.Close()
	// For an account with MFA on, the second factor rides in a header so the
	// request body stays empty; the store spends it once. It is a code or a
	// passkey's answer, never both.
	code := r.Header.Get("X-Freightctl-MFA-Code")
	if len(code) > 32 || len(r.Header.Values("X-Freightctl-MFA-Code")) > 1 || len(r.Header.Values(passkeyHeader)) > 1 {
		fail(w, 400, "invalid_browser_session_request")
		return
	}
	var passkey *store.PasskeyAssertion
	if raw := r.Header.Get(passkeyHeader); raw != "" {
		var ok bool
		if passkey, ok = parsePasskeyHeader(raw); !ok || code != "" {
			fail(w, 400, "invalid_browser_session_request")
			return
		}
	}
	session, identity, now, err := s.Service.DB.CreateBrowserSessionMFA(r.Context(), scope, r.Header.Get("Idempotency-Key"), secure.Digest(token.Bytes), s.BrowserSessionLifetime, store.MFAProof{Code: code, Key: s.mfaKey, Passkey: passkey, Origin: s.passkeyOrigin})
	if err != nil {
		failure(w, err)
		return
	}
	csrf, err := secure.BrowserCSRFToken(token.Bytes)
	if err != nil {
		failure(w, err)
		return
	}
	defer csrf.Close()
	if session.State == "active" && now.Before(session.ExpiresAt) {
		http.SetCookie(w, &http.Cookie{Name: browserCookieName, Value: scope.Tenant + "." + scope.Partner + "." + string(token.Bytes), Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode, Expires: session.ExpiresAt.UTC(), MaxAge: max(1, int(session.ExpiresAt.Sub(now)/time.Second))})
	} else {
		clearBrowserCookie(w)
	}
	s.browserResponse(w, r, session, identity, string(csrf.Bytes))
}

func (s *Server) currentBrowserSession(w http.ResponseWriter, r *http.Request) {
	proof, ok := r.Context().Value(browserContextKey{}).(browserProof)
	if !ok {
		failure(w, store.ErrUnauthorized)
		return
	}
	identity, err := s.Service.DB.Identity(r.Context(), proof.Scope)
	if err != nil {
		failure(w, err)
		return
	}
	s.browserResponse(w, r, proof.Session, identity, proof.CSRF)
}

func (s *Server) logoutBrowser(w http.ResponseWriter, r *http.Request) {
	if !sameBrowserOrigin(r, true) || !store.ValidBrowserOperationKey(r.Header.Get("Idempotency-Key")) || !noBrowserBody(w, r) {
		fail(w, 400, "invalid_browser_logout_request")
		return
	}
	tenant, partner, token, err := browserCookie(r)
	if errors.Is(err, store.ErrUnauthorized) {
		if _, present := r.Cookie(browserCookieName); present == nil {
			failure(w, err)
			return
		}
		clearBrowserCookie(w)
		w.WriteHeader(204)
		return
	}
	if err != nil {
		failure(w, err)
		return
	}
	defer token.Close()
	csrf, err := secure.BrowserCSRFToken(token.Bytes)
	if err != nil {
		failure(w, err)
		return
	}
	defer csrf.Close()
	if !secure.EqualToken(csrf.Bytes, []byte(r.Header.Get("X-CSRF-Token"))) {
		fail(w, 403, "csrf_required")
		return
	}
	scope := store.Scope{Tenant: tenant, Partner: partner, BrowserSessionHash: secure.Digest(token.Bytes)}
	err = s.Service.DB.RevokeBrowserSession(r.Context(), scope, r.Header.Get("Idempotency-Key"))
	if err != nil && !errors.Is(err, store.ErrUnauthorized) {
		failure(w, err)
		return
	}
	clearBrowserCookie(w)
	w.WriteHeader(204)
}

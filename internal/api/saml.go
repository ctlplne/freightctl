package api

import (
	"errors"
	"mime"
	"net/http"
	"time"

	"github.com/ctlplne/freightctl/internal/saml"
)

// SAML sign-in is two unauthenticated hops and one description. Start sends
// the browser to the identity provider with a deflated AuthnRequest and a
// sealed attempt cookie naming that request. The IdP returns the browser
// with an auto-submitting form that POSTs the signed response to the
// assertion consumer service (ACS). The ACS clears the attempt cookie
// first, verifies the assertion signature against the pinned certificate,
// requires it to answer exactly the request this browser started, maps
// groups to a delegated account and sets the same Strict session cookie a
// credential login would. Because that POST is cross-site, the attempt
// cookie is SameSite=None; it is useless without the IdP's signed answer.

func clearSAMLCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{Name: saml.LoginCookie, Value: "", Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteNoneMode, MaxAge: -1, Expires: time.Unix(1, 0).UTC()})
}

func (s *Server) samlStart(w http.ResponseWriter, r *http.Request) {
	if s.saml == nil {
		fail(w, 404, "saml_not_configured")
		return
	}
	if !noBrowserBody(w, r) || r.URL.RawQuery != "" {
		fail(w, 400, "invalid_saml_request")
		return
	}
	target, sealed, err := s.saml.Start()
	if err != nil {
		s.samlFailure(w, r, err)
		return
	}
	http.SetCookie(w, &http.Cookie{Name: saml.LoginCookie, Value: sealed, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteNoneMode, MaxAge: 600})
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, target, http.StatusFound)
}

func (s *Server) samlMetadata(w http.ResponseWriter, r *http.Request) {
	if s.saml == nil {
		fail(w, 404, "saml_not_configured")
		return
	}
	w.Header().Set("Content-Type", "application/samlmetadata+xml")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(s.saml.Metadata())
}

// samlForm reads exactly one SAMLResponse (and at most one RelayState, which
// freightctl never sends and so ignores) from a bounded urlencoded body.
func samlForm(w http.ResponseWriter, r *http.Request) (string, bool) {
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/x-www-form-urlencoded" || r.URL.RawQuery != "" {
		return "", false
	}
	r.Body = http.MaxBytesReader(w, r.Body, saml.MaxForm)
	if r.ParseForm() != nil {
		return "", false
	}
	form := r.PostForm
	for key, values := range form {
		if key != "SAMLResponse" && key != "RelayState" || len(values) != 1 {
			return "", false
		}
	}
	response := form.Get("SAMLResponse")
	return response, response != "" && len(form) <= 2
}

func (s *Server) samlACS(w http.ResponseWriter, r *http.Request) {
	if s.saml == nil {
		fail(w, 404, "saml_not_configured")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	// One attempt, one response: the attempt cookie is cleared whatever the
	// outcome, so a replayed form finds nothing to finish.
	clearSAMLCookie(w)
	cookie, err := r.Cookie(saml.LoginCookie)
	if err != nil {
		s.samlFailure(w, r, saml.ErrState)
		return
	}
	response, ok := samlForm(w, r)
	if !ok {
		fail(w, 400, "invalid_saml_request")
		return
	}
	signIn, err := s.saml.Finish(r.Context(), response, cookie.Value)
	if err != nil {
		s.samlFailure(w, r, err)
		return
	}
	defer signIn.Credential.Close()
	tenant, partner := s.saml.Tenant(), s.saml.Partner()
	if _, _, _, err := s.delegatedSession(w, r, tenant, partner, signIn.Credential, signIn.Scope, signIn.Key); err != nil {
		code, reason := errorStatus(err)
		refuseSignIn(w, r, code, reason)
		return
	}
	s.log.InfoContext(r.Context(), "saml_sign_in", "tenant", tenant, "partner", partner, "account", signIn.AccountID, "permissions", len(signIn.Permissions), "authn_context", signIn.AuthnContext)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *Server) samlFailure(w http.ResponseWriter, r *http.Request, err error) {
	code, reason := 0, ""
	switch {
	case errors.Is(err, saml.ErrState):
		code, reason = 400, "saml_state_invalid"
	case errors.Is(err, saml.ErrResponse):
		code, reason = 401, "saml_response_rejected"
	case errors.Is(err, saml.ErrMFA):
		code, reason = 403, "saml_mfa_required"
	case errors.Is(err, saml.ErrNoRole), errors.Is(err, saml.ErrAmbiguousRole):
		code, reason = 403, "saml_no_delegated_role"
	case errors.Is(err, saml.ErrRevoked):
		code, reason = 403, "account_revoked"
	default:
		code, reason = errorStatus(err)
	}
	line := []any{"reason", reason}
	if short := (*saml.Unconfirmed)(nil); errors.As(err, &short) {
		line = append(line, "authn_contexts", short.AuthnContexts)
	}
	s.log.WarnContext(r.Context(), "saml_sign_in_refused", line...)
	refuseSignIn(w, r, code, reason)
}

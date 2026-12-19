package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/delegation"
	"github.com/ctlplne/freightctl/internal/ldap"
)

// ldapSignIn takes a directory username and password and answers like a
// browser session login: a Strict session cookie plus identity and CSRF
// token. It is a mutation, so the request must come from this origin (a
// login-CSRF page elsewhere cannot sign a victim in as the attacker).
// ldapSignInRequest is the LDAP sign-in body: the directory user name and
// the password as a JSON string, read once into protected memory.
type ldapSignInRequest struct {
	Username string          `json:"username"`
	Password json.RawMessage `json:"password"`
}

func (s *Server) ldapSignIn(w http.ResponseWriter, r *http.Request) {
	if s.ldap == nil {
		fail(w, 404, "ldap_not_configured")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	if !sameBrowserOrigin(r, true) {
		fail(w, 403, "browser_origin_denied")
		return
	}
	if media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || media != "application/json" || r.Header.Get("Authorization") != "" {
		fail(w, 400, "invalid_ldap_sign_in_request")
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4096))
	if err != nil {
		fail(w, 400, "invalid_ldap_sign_in_request")
		return
	}
	defer secure.Clear(raw)
	var body ldapSignInRequest
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	var password string
	if d.Decode(&body) != nil || d.More() || json.Unmarshal(body.Password, &password) != nil {
		fail(w, 400, "invalid_ldap_sign_in_request")
		return
	}
	secret := secure.ProtectBytes([]byte(password))
	password = ""
	defer secret.Close()
	key := "ldap:" + secure.NewID()
	signIn, err := s.ldap.SignIn(r.Context(), body.Username, secret.Bytes, key)
	if err != nil {
		s.ldapFailure(w, r, err)
		return
	}
	defer signIn.Credential.Close()
	tenant, partner := s.ldap.Tenant(), s.ldap.Partner()
	session, identity, csrf, err := s.delegatedSession(w, r, tenant, partner, signIn.Credential, signIn.Scope, signIn.Key)
	if err != nil {
		failure(w, err)
		return
	}
	s.log.InfoContext(r.Context(), "ldap_sign_in", "tenant", tenant, "partner", partner, "account", signIn.AccountID, "permissions", len(signIn.Permissions))
	s.browserResponse(w, r, session, identity, csrf)
}

func (s *Server) ldapFailure(w http.ResponseWriter, r *http.Request, err error) {
	code, reason := 0, ""
	switch {
	case errors.Is(err, ldap.ErrInput):
		code, reason = 400, "invalid_ldap_sign_in_request"
	case errors.Is(err, ldap.ErrInvalidCredentials):
		code, reason = 401, "ldap_credentials_invalid"
	case errors.Is(err, ldap.ErrThrottled):
		code, reason = 429, "ldap_sign_in_throttled"
	case errors.Is(err, ldap.ErrBusy):
		code, reason = 503, "ldap_sign_in_busy"
	case errors.Is(err, ldap.ErrDirectory):
		code, reason = 502, "ldap_directory_unavailable"
	case errors.Is(err, delegation.ErrNoRole), errors.Is(err, delegation.ErrAmbiguousRole):
		code, reason = 403, "ldap_no_delegated_role"
	case errors.Is(err, delegation.ErrRevoked):
		code, reason = 403, "account_revoked"
	default:
		code, reason = errorStatus(err)
	}
	s.log.WarnContext(r.Context(), "ldap_sign_in_refused", "reason", reason)
	fail(w, code, reason)
}

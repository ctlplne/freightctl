package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/delegation"
	"github.com/ctlplne/freightctl/internal/radius"
)

// radiusSignIn sends a username and password to the RADIUS server. The
// server either accepts (a browser session, as with LDAP), rejects, or asks
// a question such as a one-time code; then the answer is a single-use
// challenge token and the server's prompt, and nothing is signed in yet.
// radiusSignInRequest is the RADIUS sign-in body: the user name and the
// password as a JSON string.
type radiusSignInRequest struct {
	Username string          `json:"username"`
	Password json.RawMessage `json:"password"`
}

// radiusChallengeRequest answers a question the RADIUS server asked: the
// challenge token and the response as a JSON string.
type radiusChallengeRequest struct {
	Challenge string          `json:"challenge"`
	Response  json.RawMessage `json:"response"`
}

// radiusChallengeAnswer is the question the RADIUS server asked back, such
// as a one-time code: its token, until when it may be answered, and the
// prompt to show. Fields keep the earlier map's key order.
type radiusChallengeAnswer struct {
	Challenge string `json:"challenge"`
	ExpiresAt string `json:"expires_at"`
	Prompt    string `json:"prompt"`
}

func (s *Server) radiusSignIn(w http.ResponseWriter, r *http.Request) {
	var body radiusSignInRequest
	secret, ok := s.radiusRequest(w, r, &body, func() json.RawMessage { return body.Password })
	if !ok {
		return
	}
	defer secret.Close()
	key := "radius:" + secure.NewID()
	result, err := s.radius.SignIn(r.Context(), body.Username, secret.Bytes, key)
	s.radiusResult(w, r, result, err)
}

// radiusChallenge answers a question the RADIUS server asked. The token is
// consumed whatever happens.
func (s *Server) radiusChallenge(w http.ResponseWriter, r *http.Request) {
	var body radiusChallengeRequest
	secret, ok := s.radiusRequest(w, r, &body, func() json.RawMessage { return body.Response })
	if !ok {
		return
	}
	defer secret.Close()
	key := "radius:" + secure.NewID()
	result, err := s.radius.Answer(r.Context(), body.Challenge, secret.Bytes, key)
	s.radiusResult(w, r, result, err)
}

// radiusRequest applies the same-origin, media type and size checks and
// moves the secret field into a protected buffer.
func (s *Server) radiusRequest(w http.ResponseWriter, r *http.Request, body any, field func() json.RawMessage) (*secure.Secret, bool) {
	if s.radius == nil {
		fail(w, 404, "radius_not_configured")
		return nil, false
	}
	w.Header().Set("Cache-Control", "no-store")
	if !sameBrowserOrigin(r, true) {
		fail(w, 403, "browser_origin_denied")
		return nil, false
	}
	if media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || media != "application/json" || r.Header.Get("Authorization") != "" {
		fail(w, 400, "invalid_radius_sign_in_request")
		return nil, false
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4096))
	if err != nil {
		fail(w, 400, "invalid_radius_sign_in_request")
		return nil, false
	}
	defer secure.Clear(raw)
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	var value string
	if d.Decode(body) != nil || d.More() || json.Unmarshal(field(), &value) != nil {
		fail(w, 400, "invalid_radius_sign_in_request")
		return nil, false
	}
	secret := secure.ProtectBytes([]byte(value))
	value = ""
	return secret, true
}

func (s *Server) radiusResult(w http.ResponseWriter, r *http.Request, result *radius.Result, err error) {
	if err != nil {
		s.radiusFailure(w, r, err)
		return
	}
	if c := result.Challenge; c != nil {
		s.log.InfoContext(r.Context(), "radius_challenge", "tenant", s.radius.Tenant(), "partner", s.radius.Partner())
		respond(w, 200, radiusChallengeAnswer{Challenge: c.Token, ExpiresAt: c.Expires.UTC().Format(time.RFC3339), Prompt: c.Prompt})
		return
	}
	signIn := result.SignIn
	defer signIn.Credential.Close()
	tenant, partner := s.radius.Tenant(), s.radius.Partner()
	session, identity, csrf, err := s.delegatedSession(w, r, tenant, partner, signIn.Credential, signIn.Scope, signIn.Key)
	if err != nil {
		failure(w, err)
		return
	}
	s.log.InfoContext(r.Context(), "radius_sign_in", "tenant", tenant, "partner", partner, "account", signIn.AccountID, "permissions", len(signIn.Permissions))
	s.browserResponse(w, r, session, identity, csrf)
}

func (s *Server) radiusFailure(w http.ResponseWriter, r *http.Request, err error) {
	code, reason := 0, ""
	switch {
	case errors.Is(err, radius.ErrInput):
		code, reason = 400, "invalid_radius_sign_in_request"
	case errors.Is(err, radius.ErrInvalidCredentials):
		code, reason = 401, "radius_credentials_invalid"
	case errors.Is(err, radius.ErrChallengeUnknown):
		code, reason = 401, "radius_challenge_unknown"
	case errors.Is(err, radius.ErrThrottled):
		code, reason = 429, "radius_sign_in_throttled"
	case errors.Is(err, radius.ErrBusy):
		code, reason = 503, "radius_sign_in_busy"
	case errors.Is(err, radius.ErrServer):
		code, reason = 502, "radius_server_unavailable"
	case errors.Is(err, delegation.ErrNoRole), errors.Is(err, delegation.ErrAmbiguousRole):
		code, reason = 403, "radius_no_delegated_role"
	case errors.Is(err, delegation.ErrRevoked):
		code, reason = 403, "account_revoked"
	default:
		code, reason = errorStatus(err)
	}
	s.log.WarnContext(r.Context(), "radius_sign_in_refused", "reason", reason)
	fail(w, code, reason)
}

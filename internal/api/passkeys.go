package api

import (
	"encoding/base64"
	"errors"
	"net/http"
	"strings"

	"github.com/ctlplne/freightctl/internal/store"
)

// passkeyRoutes is the one list the mux registers and the contract test
// compares against docs/api/mfa.openapi.json. Passkeys are a second way to
// pass an account's two-step sign-in: the person's device keeps a private
// key, freightctl keeps the public half and checks each answer against a
// fresh challenge.
var passkeyRoutes = []string{
	"GET /v1/tenants/{tenant}/partners/{partner}/mfa/passkeys",
	"POST /v1/tenants/{tenant}/partners/{partner}/mfa/passkeys/registration",
	"POST /v1/tenants/{tenant}/partners/{partner}/mfa/passkeys",
	"DELETE /v1/tenants/{tenant}/partners/{partner}/mfa/passkeys/{passkey}",
	"POST /v1/tenants/{tenant}/partners/{partner}/mfa/passkeys/sign-in",
	"GET /v1/tenants/{tenant}/partners/{partner}/accounts/{account}/mfa/passkeys",
	"DELETE /v1/tenants/{tenant}/partners/{partner}/accounts/{account}/mfa/passkeys/{passkey}",
}

// passkeyHeader carries a passkey's sign-in answer on POST browser-session,
// beside (never with) X-Freightctl-MFA-Code, so the request body stays
// empty: four base64url parts without padding, joined by dots.
const passkeyHeader = "X-Freightctl-MFA-Passkey"

// passkeyRegistrationRequest is a browser's answer to
// navigator.credentials.create, base64url without padding, and the name
// the person gave the key.
type passkeyRegistrationRequest struct {
	Label             string `json:"label"`
	ClientDataJSON    string `json:"client_data_json"`
	AttestationObject string `json:"attestation_object"`
}

// passkeyList is the caller's own active passkeys.
type passkeyList struct {
	Passkeys []store.Passkey `json:"passkeys"`
}

func (s *Server) passkeys(w http.ResponseWriter, r *http.Request) {
	scope, err := scope(r)
	if err != nil {
		failure(w, err)
		return
	}
	key := r.Header.Get("Idempotency-Key")
	var result any
	switch r.Pattern {
	case passkeyRoutes[0]:
		var list []store.Passkey
		if list, err = s.Service.DB.Passkeys(r.Context(), scope); err == nil {
			result = passkeyList{Passkeys: list}
		}
	case passkeyRoutes[1]:
		if !noBrowserBody(w, r) {
			err = store.ErrPasskeyInput
		} else {
			result, err = s.Service.DB.BeginPasskeyRegistration(r.Context(), scope, s.passkeyOrigin)
		}
	case passkeyRoutes[2]:
		var body passkeyRegistrationRequest
		if boundedControlInput(w, r, 16<<10, &body) != nil {
			err = store.ErrPasskeyInput
			break
		}
		clientData, e1 := base64.RawURLEncoding.DecodeString(body.ClientDataJSON)
		attestation, e2 := base64.RawURLEncoding.DecodeString(body.AttestationObject)
		if e1 != nil || e2 != nil {
			err = store.ErrPasskeyInput
			break
		}
		result, err = s.Service.DB.FinishPasskeyRegistration(r.Context(), scope, key, store.PasskeyAttestation{Label: body.Label, ClientDataJSON: clientData, AttestationObject: attestation}, s.passkeyOrigin)
	case passkeyRoutes[3]:
		if !noBrowserBody(w, r) {
			err = store.ErrPasskeyInput
		} else {
			result, err = s.Service.DB.RemovePasskey(r.Context(), scope, key, r.PathValue("passkey"), s.passkeyOrigin)
		}
	case passkeyRoutes[4]:
		if !noBrowserBody(w, r) {
			err = store.ErrPasskeyInput
		} else {
			result, err = s.Service.DB.BeginPasskeySignIn(r.Context(), scope, s.passkeyOrigin)
		}
	case passkeyRoutes[5]:
		var list []store.Passkey
		if list, err = s.Service.DB.AccountPasskeys(r.Context(), scope, r.PathValue("account")); err == nil {
			result = passkeyList{Passkeys: list}
		}
	case passkeyRoutes[6]:
		if !noBrowserBody(w, r) {
			err = store.ErrPasskeyInput
		} else {
			result, err = s.Service.DB.RemoveAccountPasskey(r.Context(), scope, key, r.PathValue("account"), r.PathValue("passkey"))
		}
	default:
		err = store.ErrPasskeyInput
	}
	// Inside a signed-in session a refused key is about the key, not the
	// session: 422 keeps the person signed in, while sign-in answers 401.
	if errors.Is(err, store.ErrPasskeyRejected) {
		fail(w, 422, "passkey_rejected")
		return
	}
	if err != nil {
		failure(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	respond(w, 200, result)
}

// parsePasskeyHeader reads credential_id.authenticator_data.client_data_json.signature.
func parsePasskeyHeader(raw string) (*store.PasskeyAssertion, bool) {
	if len(raw) > 8192 {
		return nil, false
	}
	parts := strings.Split(raw, ".")
	if len(parts) != 4 {
		return nil, false
	}
	var out [4][]byte
	for i, p := range parts {
		b, err := base64.RawURLEncoding.DecodeString(p)
		if err != nil || len(b) == 0 {
			return nil, false
		}
		out[i] = b
	}
	return &store.PasskeyAssertion{CredentialID: out[0], AuthenticatorData: out[1], ClientDataJSON: out[2], Signature: out[3]}, true
}

// passkeyStatus names each refusal and the next step: turn two-step
// sign-in on first, manage keys from a signed-in browser, try the key
// again, or ask the operator to set --passkey-origin.
func passkeyStatus(err error) (int, string, bool) {
	switch {
	case errors.Is(err, store.ErrPasskeyInput):
		return 400, "invalid_passkey_command", true
	case errors.Is(err, store.ErrPasskeyRejected):
		return 401, "passkey_rejected", true
	case errors.Is(err, store.ErrPasskeySession):
		return 403, "passkey_session_required", true
	case errors.Is(err, store.ErrPasskeyNotFound):
		return 404, "passkey_not_found", true
	case errors.Is(err, store.ErrPasskeyNeedsMFA):
		return 409, "passkey_needs_mfa", true
	case errors.Is(err, store.ErrPasskeyLimit):
		return 409, "passkey_limit", true
	case errors.Is(err, store.ErrPasskeyChallenges):
		return 429, "passkey_challenge_limit", true
	case errors.Is(err, store.ErrPasskeyUnavailable):
		return 503, "passkeys_unavailable", true
	}
	return 0, "", false
}

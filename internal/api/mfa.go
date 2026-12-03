package api

import (
	"errors"
	"net/http"

	"github.com/ctlplne/freightctl/internal/store"
)

// mfaIssuer is the name authenticator apps show beside the account label.
const mfaIssuer = "freightctl"

// mfaRoutes is the one list the mux registers and the OpenAPI contract test
// compares against docs/api/mfa.openapi.json.
var mfaRoutes = []string{
	"GET /v1/tenants/{tenant}/partners/{partner}/mfa",
	"POST /v1/tenants/{tenant}/partners/{partner}/mfa/enrollment",
	"POST /v1/tenants/{tenant}/partners/{partner}/mfa/confirmation",
	"POST /v1/tenants/{tenant}/partners/{partner}/mfa/disable",
	"GET /v1/tenants/{tenant}/partners/{partner}/accounts/{account}/mfa",
	"POST /v1/tenants/{tenant}/partners/{partner}/accounts/{account}/mfa/reset",
}

type mfaCodeRequest struct {
	Code string `json:"code"`
}

// mfa serves the caller's own multi-factor enrollment and an administrator's
// status and reset for other accounts. The same store calls back the CLI, so
// PostgreSQL rechecks every transition either way. MFA management is not an
// MCP tool: it protects a person's interactive sign-in, not agent calls.
func (s *Server) mfa(w http.ResponseWriter, r *http.Request) {
	scope, err := scope(r)
	if err != nil {
		failure(w, err)
		return
	}
	key := r.Header.Get("Idempotency-Key")
	var result any
	switch r.Pattern {
	case "GET /v1/tenants/{tenant}/partners/{partner}/mfa":
		result, err = s.Service.DB.MFAStatusOf(r.Context(), scope, "")
	case "GET /v1/tenants/{tenant}/partners/{partner}/accounts/{account}/mfa":
		result, err = s.Service.DB.MFAStatusOf(r.Context(), scope, r.PathValue("account"))
	case "POST /v1/tenants/{tenant}/partners/{partner}/mfa/enrollment":
		if !noBrowserBody(w, r) {
			err = store.ErrMFAInput
		} else {
			result, err = s.Service.DB.BeginMFAEnrollment(r.Context(), scope, key, s.mfaKey, mfaIssuer)
		}
	case "POST /v1/tenants/{tenant}/partners/{partner}/mfa/confirmation", "POST /v1/tenants/{tenant}/partners/{partner}/mfa/disable":
		var body mfaCodeRequest
		if boundedControlInput(w, r, 1<<10, &body) != nil || len(body.Code) > 32 {
			err = store.ErrMFAInput
		} else if r.Pattern == "POST /v1/tenants/{tenant}/partners/{partner}/mfa/confirmation" {
			result, err = s.Service.DB.ConfirmMFAEnrollment(r.Context(), scope, key, body.Code, s.mfaKey)
		} else {
			result, err = s.Service.DB.DisableMFA(r.Context(), scope, key, body.Code, s.mfaKey)
		}
	case "POST /v1/tenants/{tenant}/partners/{partner}/accounts/{account}/mfa/reset":
		if !noBrowserBody(w, r) {
			err = store.ErrMFAInput
		} else {
			result, err = s.Service.DB.ResetMFA(r.Context(), scope, key, r.PathValue("account"))
		}
	default:
		err = store.ErrMFAInput
	}
	// Inside a signed-in session a missing or wrong code is about the code,
	// not the session: 422 keeps the caller signed in, while sign-in itself
	// answers 401.
	if errors.Is(err, store.ErrMFAInvalid) || errors.Is(err, store.ErrMFARequired) {
		_, message, _ := mfaStatus(err)
		fail(w, 422, message)
		return
	}
	if err != nil {
		failure(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	respond(w, 200, result)
}

// mfaStatus names each refusal so the caller knows the next step: type a
// code, try a newer code, wait out the lock, or ask an operator to configure
// the key.
func mfaStatus(err error) (int, string, bool) {
	switch {
	case errors.Is(err, store.ErrMFAInput):
		return 400, "invalid_mfa_command", true
	case errors.Is(err, store.ErrMFARequired):
		return 401, "mfa_required", true
	case errors.Is(err, store.ErrMFAInvalid):
		return 401, "mfa_code_rejected", true
	case errors.Is(err, store.ErrMFALocked):
		return 429, "mfa_locked", true
	case errors.Is(err, store.ErrMFAUnavailable):
		return 503, "mfa_unavailable", true
	case errors.Is(err, store.ErrMFAState):
		return 409, "mfa_state_conflict", true
	}
	return 0, "", false
}

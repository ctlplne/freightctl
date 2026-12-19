package api

import (
	"errors"
	"net/http"

	"github.com/ctlplne/freightctl/internal/store"
)

// Pause and drain (store/partner_automation.go): any account reads whether
// the partner's automation is paused; account managers also see the drain
// count, pause, and resume.
var partnerAutomationRoutes = []string{
	"GET /v1/tenants/{tenant}/partners/{partner}/automation",
	"POST /v1/tenants/{tenant}/partners/{partner}/automation/pause",
	"POST /v1/tenants/{tenant}/partners/{partner}/automation/pauses/{pause}/resume",
}

// automationPauseRequest says why the partner's automation is paused, as
// people will read it.
type automationPauseRequest struct {
	Reason string `json:"reason"`
}

func (s *Server) partnerAutomation(w http.ResponseWriter, r *http.Request) {
	scope, err := scope(r)
	if err != nil {
		failure(w, err)
		return
	}
	var result any
	if r.Pattern == partnerAutomationRoutes[0] {
		result, err = s.Service.DB.PartnerAutomationStatus(r.Context(), scope)
	} else {
		key, _, valid := tusHeader(r, "Idempotency-Key")
		if !valid || !store.ValidBrowserOperationKey(key) {
			fail(w, 400, "invalid_automation_pause")
			return
		}
		if r.Pattern == partnerAutomationRoutes[1] {
			var request automationPauseRequest
			if boundedControlInput(w, r, 2<<10, &request) != nil {
				fail(w, 400, "invalid_automation_pause")
				return
			}
			var pause *store.AutomationPause
			if pause, err = s.Service.DB.PausePartnerAutomation(r.Context(), scope, key, request.Reason); err == nil && !pause.Replayed {
				respond(w, 201, pause)
				return
			}
			result = pause
		} else {
			result, err = s.Service.DB.ResumePartnerAutomation(r.Context(), scope, r.PathValue("pause"))
		}
	}
	if err != nil {
		failure(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	respond(w, 200, result)
}

// partnerAutomationStatus names a pause request's own refusal.
func partnerAutomationStatus(err error) (int, string, bool) {
	if errors.Is(err, store.ErrAutomationInput) {
		return 400, "invalid_automation_pause", true
	}
	return 0, "", false
}

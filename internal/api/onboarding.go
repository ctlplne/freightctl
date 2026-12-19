package api

import (
	"net/http"
	"strconv"

	"github.com/ctlplne/freightctl/internal/store"
)

// onboardingPlanRoutes are the onboarding plan, probe, test and exchange
// review routes the contract test compares against
// docs/api/onboarding-plans.openapi.json; the mux registers each by index.
var onboardingPlanRoutes = []string{
	"GET /v1/tenants/{tenant}/partners/{partner}/onboarding-plans",
	"POST /v1/tenants/{tenant}/partners/{partner}/onboarding-plans",
	"GET /v1/tenants/{tenant}/partners/{partner}/onboarding-plans/{plan}",
	"GET /v1/tenants/{tenant}/partners/{partner}/onboarding-plans/{plan}/probes",
	"POST /v1/tenants/{tenant}/partners/{partner}/onboarding-probes",
	"GET /v1/tenants/{tenant}/partners/{partner}/onboarding-probes/{probe}",
	"POST /v1/tenants/{tenant}/partners/{partner}/onboarding-probes/{probe}/work",
	"POST /v1/tenants/{tenant}/partners/{partner}/onboarding-exchange-review",
	"POST /v1/tenants/{tenant}/partners/{partner}/onboarding-tests/preview",
	"POST /v1/tenants/{tenant}/partners/{partner}/onboarding-tests",
	"GET /v1/tenants/{tenant}/partners/{partner}/onboarding-tests/{test}",
	"GET /v1/tenants/{tenant}/partners/{partner}/onboarding-tests/{test}/review",
	"GET /v1/tenants/{tenant}/partners/{partner}/onboarding-plans/{plan}/tests",
}

func (s *Server) onboarding(w http.ResponseWriter, r *http.Request) {
	scope, err := scope(r)
	if err != nil {
		failure(w, err)
		return
	}
	var result any
	if r.Method == http.MethodPost {
		var request store.OnboardingCommand
		if workflowInput(w, r, &request) != nil {
			err = store.ErrOnboardingInput
		} else {
			result, err = s.Service.DB.SaveOnboarding(r.Context(), scope, r.Header.Get("Idempotency-Key"), request)
		}
	} else if id := r.PathValue("plan"); id != "" {
		version := 0
		if value := r.URL.Query().Get("version"); value != "" {
			version, err = strconv.Atoi(value)
		}
		if err != nil {
			err = store.ErrOnboardingInput
		} else {
			result, err = s.Service.DB.Onboarding(r.Context(), scope, id, version)
		}
	} else {
		limit := 50
		if value := r.URL.Query().Get("limit"); value != "" {
			limit, err = strconv.Atoi(value)
		}
		if err != nil {
			err = store.ErrOnboardingInput
		} else {
			result, err = s.Service.DB.OnboardingPlans(r.Context(), scope, r.URL.Query().Get("after"), limit)
		}
	}
	if err != nil {
		failure(w, err)
		return
	}
	respond(w, http.StatusOK, result)
}

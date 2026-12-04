package api

import (
	"errors"
	"net/http"
	"strconv"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
)

// Remote agents: managers issue one-time enrollments, list, rotate and
// revoke agents; an agent reports its own presence. See docs/agents.md.
var agentRoutes = []string{
	"POST /v1/tenants/{tenant}/partners/{partner}/agents/enrollments",
	"POST /v1/tenants/{tenant}/partners/{partner}/agents/enrollments/{enrollment}/withdraw",
	"GET /v1/tenants/{tenant}/partners/{partner}/agents",
	"GET /v1/tenants/{tenant}/partners/{partner}/agents/{agent}",
	"POST /v1/tenants/{tenant}/partners/{partner}/agents/{agent}/rotate",
	"POST /v1/tenants/{tenant}/partners/{partner}/agents/{agent}/revoke",
	"POST /v1/tenants/{tenant}/partners/{partner}/agents/heartbeat",
}

// The one route an agent calls before it has an account: the one-time code
// in the body is the authority, and it creates only that enrollment's agent.
var agentEnrollRoutes = []string{
	"POST /v1/shared/{tenant}/{partner}/agent-enrollments/{enrollment}/claim",
}

type agentClaimRequest struct {
	Code           string `json:"code"`
	CredentialHash string `json:"credential_sha256"`
}

type agentRotateRequest struct {
	NextCredentialHash string `json:"next_credential_sha256"`
}

func (s *Server) agents(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	scope, err := scope(r)
	if err != nil {
		failure(w, err)
		return
	}
	key := r.Header.Get("Idempotency-Key")
	var result any
	code := 200
	switch r.Pattern {
	case agentRoutes[0]:
		var in store.AgentEnrollmentRequest
		if boundedControlInput(w, r, 4<<10, &in) != nil {
			err = store.ErrAgentInput
			break
		}
		var issued *store.AgentEnrollmentResult
		if issued, err = s.Service.DB.CreateAgentEnrollment(r.Context(), scope, key, in); err == nil && !issued.Replayed {
			code = 201
		}
		result = issued
	case agentRoutes[1]:
		result, err = s.Service.DB.WithdrawAgentEnrollment(r.Context(), scope, key, r.PathValue("enrollment"))
	case agentRoutes[2]:
		limit := 50
		if value := r.URL.Query().Get("limit"); value != "" {
			if limit, err = strconv.Atoi(value); err != nil {
				err = store.ErrAgentInput
				break
			}
		}
		result, err = s.Service.DB.Agents(r.Context(), scope, r.URL.Query().Get("after"), limit)
	case agentRoutes[3]:
		id := r.PathValue("agent")
		if id == "self" {
			id = ""
		}
		result, err = s.Service.DB.AgentStatus(r.Context(), scope, id)
	case agentRoutes[4]:
		var in agentRotateRequest
		if boundedControlInput(w, r, 1<<10, &in) != nil {
			err = store.ErrAgentInput
			break
		}
		result, err = s.Service.DB.RotateAgent(r.Context(), scope, key, r.PathValue("agent"), in.NextCredentialHash)
	case agentRoutes[5]:
		result, err = s.Service.DB.RevokeAgent(r.Context(), scope, key, r.PathValue("agent"))
	case agentRoutes[6]:
		var in store.AgentReport
		if boundedControlInput(w, r, 2<<10, &in) != nil {
			err = store.ErrAgentInput
			break
		}
		result, err = s.Service.DB.AgentHeartbeat(r.Context(), scope, in)
	}
	if err != nil {
		failure(w, err)
		return
	}
	respond(w, code, result)
}

func (s *Server) claimAgentEnrollment(w http.ResponseWriter, r *http.Request) {
	if !s.shareSlot(w) {
		return
	}
	defer func() { <-s.shareSlots }()
	w.Header().Set("Cache-Control", "no-store")
	var in agentClaimRequest
	if boundedControlInput(w, r, 1<<10, &in) != nil || len(in.Code) != 64 {
		failure(w, store.ErrEnrollmentNotFound)
		return
	}
	code := []byte(in.Code)
	digest := secure.Digest(code)
	secure.Clear(code)
	agent, err := s.Service.DB.ClaimAgentEnrollment(r.Context(), r.PathValue("tenant"), r.PathValue("partner"), r.PathValue("enrollment"), digest, in.CredentialHash)
	if err != nil {
		failure(w, err)
		return
	}
	respond(w, 201, agent)
}

// agentStatus names each agent-only refusal.
func agentStatus(err error) (int, string, bool) {
	switch {
	case errors.Is(err, store.ErrAgentInput):
		return 400, "invalid_agent_command", true
	case errors.Is(err, store.ErrEnrollmentNotFound):
		return 404, "agent_enrollment_not_found", true
	case errors.Is(err, store.ErrEnrollmentUsed):
		return 410, "agent_enrollment_used", true
	case errors.Is(err, store.ErrEnrollmentExpired):
		return 410, "agent_enrollment_expired", true
	case errors.Is(err, store.ErrEnrollmentManager):
		return 410, "agent_enrollment_unavailable", true
	case errors.Is(err, store.ErrAgentProposal):
		return 409, "agent_proposal_mismatch", true
	}
	return 0, "", false
}

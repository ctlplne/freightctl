package api

import (
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/ctlplne/freightctl/internal/workflow"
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
	"POST /v1/tenants/{tenant}/partners/{partner}/agent-jobs",
	"GET /v1/tenants/{tenant}/partners/{partner}/agent-jobs",
	"GET /v1/tenants/{tenant}/partners/{partner}/agent-jobs/{job}",
	"POST /v1/tenants/{tenant}/partners/{partner}/agent-jobs/{job}/cancel",
	"POST /v1/tenants/{tenant}/partners/{partner}/agent-jobs/lease",
	"POST /v1/tenants/{tenant}/partners/{partner}/agent-jobs/{job}/renew",
	"POST /v1/tenants/{tenant}/partners/{partner}/agent-jobs/{job}/complete",
	"POST /v1/tenants/{tenant}/partners/{partner}/agent-job-schedules",
	"GET /v1/tenants/{tenant}/partners/{partner}/agent-job-schedules",
	"GET /v1/tenants/{tenant}/partners/{partner}/agent-job-schedules/{schedule}",
	"POST /v1/tenants/{tenant}/partners/{partner}/agent-job-schedules/{schedule}/pause",
	"POST /v1/tenants/{tenant}/partners/{partner}/agent-job-schedules/{schedule}/resume",
	"POST /v1/tenants/{tenant}/partners/{partner}/agent-job-schedules/{schedule}/cancel",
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

// agentJobLease answers an agent's lease request: the job it now holds,
// or null when none is due.
type agentJobLease struct {
	Job *store.AgentJob `json:"job"`
}

// agentJobRenewRequest names the fence of the lease being renewed, so a
// stale holder cannot extend a lease another took over.
type agentJobRenewRequest struct {
	Fence int64 `json:"fence"`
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
	case agentRoutes[7]:
		var in store.AgentJobRequest
		if boundedControlInput(w, r, 4<<10, &in) != nil {
			err = store.ErrAgentJobInput
			break
		}
		var created *store.AgentJobCommandResult
		if created, err = s.Service.DB.CreateAgentJob(r.Context(), scope, key, in); err == nil && !created.Replayed {
			code = 201
		}
		result = created
	case agentRoutes[8]:
		limit := 50
		if value := r.URL.Query().Get("limit"); value != "" {
			if limit, err = strconv.Atoi(value); err != nil {
				err = store.ErrAgentJobInput
				break
			}
		}
		result, err = s.Service.DB.AgentJobs(r.Context(), scope, r.URL.Query().Get("agent_id"), r.URL.Query().Get("after"), limit)
	case agentRoutes[9]:
		result, err = s.Service.DB.AgentJobStatus(r.Context(), scope, r.PathValue("job"))
	case agentRoutes[10]:
		result, err = s.Service.DB.CancelAgentJob(r.Context(), scope, key, r.PathValue("job"))
	case agentRoutes[11]:
		var job *store.AgentJob
		job, err = s.Service.DB.LeaseAgentJob(r.Context(), scope)
		result = agentJobLease{Job: job}
	case agentRoutes[12]:
		var in agentJobRenewRequest
		if boundedControlInput(w, r, 1<<10, &in) != nil {
			err = store.ErrAgentJobInput
			break
		}
		result, err = s.Service.DB.RenewAgentJob(r.Context(), scope, r.PathValue("job"), in.Fence)
	case agentRoutes[13]:
		// Up to 100 files of up to 255-byte names: larger than other control
		// bodies, still bounded.
		var in store.AgentJobReport
		r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
		if data, readErr := io.ReadAll(r.Body); readErr != nil || workflow.Decode(data, &in) != nil {
			err = store.ErrAgentJobInput
			break
		}
		result, err = s.Service.DB.CompleteAgentJob(r.Context(), scope, r.PathValue("job"), in)
	case agentRoutes[14]:
		var in store.AgentJobScheduleRequest
		if boundedControlInput(w, r, 4<<10, &in) != nil {
			err = store.ErrAgentJobInput
			break
		}
		var created *store.AgentJobScheduleResult
		if created, err = s.Service.DB.CreateAgentJobSchedule(r.Context(), scope, key, in); err == nil && !created.Replayed {
			code = 201
		}
		result = created
	case agentRoutes[15]:
		limit := 50
		if value := r.URL.Query().Get("limit"); value != "" {
			if limit, err = strconv.Atoi(value); err != nil {
				err = store.ErrAgentJobInput
				break
			}
		}
		result, err = s.Service.DB.AgentJobSchedules(r.Context(), scope, r.URL.Query().Get("agent_id"), r.URL.Query().Get("after"), limit)
	case agentRoutes[16]:
		result, err = s.Service.DB.AgentJobScheduleStatus(r.Context(), scope, r.PathValue("schedule"))
	case agentRoutes[17], agentRoutes[18], agentRoutes[19]:
		action := r.Pattern[strings.LastIndex(r.Pattern, "/")+1:]
		result, err = s.Service.DB.ChangeAgentJobSchedule(r.Context(), scope, key, r.PathValue("schedule"), action)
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
	case errors.Is(err, store.ErrAgentJobInput):
		return 400, "invalid_agent_job", true
	case errors.Is(err, store.ErrAgentLease):
		return 409, "agent_job_lease_lost", true
	}
	return 0, "", false
}

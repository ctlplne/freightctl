package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"strings"

	"github.com/ctlplne/freightctl/internal/partnerconfig"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/ctlplne/freightctl/internal/workflow"
)

// Declarative partner configuration over HTTPS: the same plan and apply as
// freightctl config-plan and config-apply, as the calling account.
var partnerConfigRoutes = []string{
	"POST /v1/tenants/{tenant}/partners/{partner}/configuration/plan",
	"POST /v1/tenants/{tenant}/partners/{partner}/configuration/apply",
}

type configApplyRequest struct {
	Configuration json.RawMessage `json:"configuration"`
	PlanSHA256    string          `json:"plan_sha256"`
}

type configApplyResult struct {
	Report          *partnerconfig.Report `json:"report"`
	PendingAfter    int                   `json:"pending_after"`
	PlanSHA256After string                `json:"plan_sha256_after"`
}

type configRefusal struct {
	Error  string `json:"error"`
	Detail string `json:"detail"`
}

var reviewedPlan = regexp.MustCompile(`^[0-9a-f]{64}$`)

// apiPartnerState reads and changes the partner through the same services
// every other route uses, as the calling account.
type apiPartnerState struct {
	s     *Server
	scope store.Scope
}

func (a apiPartnerState) Stat(ctx context.Context, p string) (*store.PathEntry, error) {
	return a.s.Service.StatPath(ctx, a.scope, p)
}
func (a apiPartnerState) Templates(ctx context.Context) ([]store.AccountTemplate, error) {
	return a.s.Service.DB.AccountTemplates(ctx, a.scope)
}
func (a apiPartnerState) Groups(ctx context.Context) ([]store.AccountGroup, error) {
	return a.s.Service.DB.AccountGroups(ctx, a.scope)
}
func (a apiPartnerState) ChangeGroup(ctx context.Context, c store.AccountGroupCommand) (*store.AccountGroupResult, error) {
	return a.s.Service.DB.ChangeAccountGroup(ctx, a.scope, c)
}
func (a apiPartnerState) Retention(ctx context.Context) (*store.RetentionPolicy, error) {
	return a.s.Service.DB.RetentionPolicy(ctx, a.scope)
}
func (a apiPartnerState) AccountInactivity(ctx context.Context) (*store.AccountInactivity, error) {
	rule, _, err := a.s.Service.DB.AccountInactivity(ctx, a.scope, 0)
	return rule, err
}
func (a apiPartnerState) SetAccountInactivity(ctx context.Context, c store.AccountInactivityCommand) (*store.AccountInactivityResult, error) {
	return a.s.Service.DB.SetAccountInactivity(ctx, a.scope, c)
}
func (a apiPartnerState) LinkGrace(ctx context.Context) (*store.LinkGrace, error) {
	return a.s.Service.DB.LinkGrace(ctx, a.scope)
}
func (a apiPartnerState) SetLinkGrace(ctx context.Context, c store.LinkGraceCommand) (*store.LinkGraceResult, error) {
	return a.s.Service.DB.SetLinkGrace(ctx, a.scope, c)
}
func (a apiPartnerState) GroupInactivity(ctx context.Context, group string) (*store.AccountGroupInactivity, error) {
	rule, _, err := a.s.Service.DB.AccountGroupInactivity(ctx, a.scope, group, 0)
	return rule, err
}
func (a apiPartnerState) SetGroupInactivity(ctx context.Context, group string, c store.AccountInactivityCommand) (*store.AccountGroupInactivityResult, error) {
	return a.s.Service.DB.SetAccountGroupInactivity(ctx, a.scope, group, c)
}
func (a apiPartnerState) Branding(ctx context.Context) (*store.Branding, error) {
	return a.s.Service.DB.Branding(ctx, a.scope)
}
func (a apiPartnerState) PathCommand(ctx context.Context, key string, c store.PathCommand) (*store.PathResult, error) {
	return a.s.Service.PathCommand(ctx, a.scope, key, c)
}
func (a apiPartnerState) ChangeTemplate(ctx context.Context, c store.AccountTemplateCommand) (*store.AccountTemplateResult, error) {
	return a.s.Service.DB.ChangeAccountTemplate(ctx, a.scope, c)
}
func (a apiPartnerState) SetRetention(ctx context.Context, key string, c store.RetentionPolicyCommand) (*store.RetentionResult, error) {
	return a.s.Service.DB.SetRetentionPolicy(ctx, a.scope, key, c)
}
func (a apiPartnerState) SetBranding(ctx context.Context, in store.BrandingInput) (*store.Branding, error) {
	return a.s.Service.DB.SetBranding(ctx, a.scope, in)
}
func (a apiPartnerState) Workflow(ctx context.Context, id string) (*store.Configuration, error) {
	return (&workflow.Service{Custody: a.s.Service, Processor: a.s.Checks}).Newest(ctx, a.scope, id)
}
func (a apiPartnerState) DraftWorkflow(ctx context.Context, key string, r workflow.DraftRequest) (*workflow.Result, error) {
	return (&workflow.Service{Custody: a.s.Service, Processor: a.s.Checks}).Draft(ctx, a.scope, key, r)
}
func (a apiPartnerState) Schedule(ctx context.Context, id string) (*store.ScheduleSummary, error) {
	return (&workflow.Service{Custody: a.s.Service, Processor: a.s.Checks}).NewestSchedule(ctx, a.scope, id)
}
func (a apiPartnerState) PreviewSchedule(ctx context.Context, x workflow.ScheduleSelection) (*workflow.SchedulePreview, error) {
	return (&workflow.Service{Custody: a.s.Service, Processor: a.s.Checks}).PreviewSchedule(ctx, a.scope, x)
}
func (a apiPartnerState) DraftSchedule(ctx context.Context, key string, r workflow.ScheduleDraftRequest) (*workflow.Result, error) {
	return (&workflow.Service{Custody: a.s.Service, Processor: a.s.Checks}).DraftSchedule(ctx, a.scope, key, r)
}

func configFailure(w http.ResponseWriter, err error) {
	if errors.Is(err, partnerconfig.ErrConfig) {
		w.Header().Set("Cache-Control", "no-store")
		respond(w, 400, configRefusal{Error: "invalid_partner_configuration", Detail: strings.TrimPrefix(err.Error(), partnerconfig.ErrConfig.Error()+": ")})
		return
	}
	failure(w, err)
}

func (s *Server) partnerConfiguration(w http.ResponseWriter, r *http.Request) {
	scope, err := scope(r)
	if err != nil {
		failure(w, err)
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, partnerconfig.MaxBytes+1024))
	if err != nil {
		configFailure(w, errors.Join(partnerconfig.ErrConfig, errors.New("the request is larger than the configuration bound")))
		return
	}
	state := apiPartnerState{s: s, scope: scope}
	if r.Pattern == partnerConfigRoutes[0] {
		config, err := partnerconfig.Decode(raw)
		if err != nil {
			configFailure(w, err)
			return
		}
		plan, err := partnerconfig.MakePlan(r.Context(), state, config)
		if err != nil {
			configFailure(w, err)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		respond(w, 200, plan)
		return
	}
	var in configApplyRequest
	d := json.NewDecoder(strings.NewReader(string(raw)))
	d.DisallowUnknownFields()
	if err = d.Decode(&in); err != nil || d.More() || !reviewedPlan.MatchString(in.PlanSHA256) {
		configFailure(w, errors.Join(partnerconfig.ErrConfig, errors.New(`the body is {"configuration": {...}, "plan_sha256": "<the plan you reviewed>"}`)))
		return
	}
	config, err := partnerconfig.Decode(in.Configuration)
	if err != nil {
		configFailure(w, err)
		return
	}
	report, err := partnerconfig.Apply(r.Context(), state, state, config, in.PlanSHA256)
	if err != nil {
		if errors.Is(err, store.ErrRevision) {
			err = partnerconfig.ErrPlanChanged
		}
		configFailure(w, err)
		return
	}
	after, err := partnerconfig.MakePlan(r.Context(), state, config)
	if err != nil {
		configFailure(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	respond(w, 200, configApplyResult{Report: report, PendingAfter: after.Pending, PlanSHA256After: after.PlanSHA256})
}

// partnerConfigStatus names a plan that no longer matches the partner.
func partnerConfigStatus(err error) (int, string, bool) {
	if errors.Is(err, partnerconfig.ErrPlanChanged) {
		return 409, "plan_changed", true
	}
	if errors.Is(err, partnerconfig.ErrConfig) {
		return 400, "invalid_partner_configuration", true
	}
	return 0, "", false
}

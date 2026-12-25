package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"os"
	"os/signal"
	"regexp"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/partnerconfig"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/ctlplne/freightctl/internal/workflow"
)

// partnerState reads and changes one partner through the ordinary guarded
// services, as the configuring account.
type partnerState struct {
	db    *store.Store
	svc   *custody.Service
	scope store.Scope
}

func (s partnerState) Stat(ctx context.Context, p string) (*store.PathEntry, error) {
	return s.svc.StatPath(ctx, s.scope, p)
}
func (s partnerState) Templates(ctx context.Context) ([]store.AccountTemplate, error) {
	return s.db.AccountTemplates(ctx, s.scope)
}
func (s partnerState) Groups(ctx context.Context) ([]store.AccountGroup, error) {
	return s.db.AccountGroups(ctx, s.scope)
}
func (s partnerState) ChangeGroup(ctx context.Context, c store.AccountGroupCommand) (*store.AccountGroupResult, error) {
	return s.db.ChangeAccountGroup(ctx, s.scope, c)
}
func (s partnerState) Retention(ctx context.Context) (*store.RetentionPolicy, error) {
	return s.db.RetentionPolicy(ctx, s.scope)
}
func (s partnerState) AccountInactivity(ctx context.Context) (*store.AccountInactivity, error) {
	rule, _, err := s.db.AccountInactivity(ctx, s.scope, 0)
	return rule, err
}
func (s partnerState) SetAccountInactivity(ctx context.Context, c store.AccountInactivityCommand) (*store.AccountInactivityResult, error) {
	return s.db.SetAccountInactivity(ctx, s.scope, c)
}
func (s partnerState) LinkGrace(ctx context.Context) (*store.LinkGrace, error) {
	return s.db.LinkGrace(ctx, s.scope)
}
func (s partnerState) SetLinkGrace(ctx context.Context, c store.LinkGraceCommand) (*store.LinkGraceResult, error) {
	return s.db.SetLinkGrace(ctx, s.scope, c)
}
func (s partnerState) GroupInactivity(ctx context.Context, group string) (*store.AccountGroupInactivity, error) {
	rule, _, err := s.db.AccountGroupInactivity(ctx, s.scope, group, 0)
	return rule, err
}
func (s partnerState) SetGroupInactivity(ctx context.Context, group string, c store.AccountInactivityCommand) (*store.AccountGroupInactivityResult, error) {
	return s.db.SetAccountGroupInactivity(ctx, s.scope, group, c)
}
func (s partnerState) Branding(ctx context.Context) (*store.Branding, error) {
	return s.db.Branding(ctx, s.scope)
}
func (s partnerState) PathCommand(ctx context.Context, key string, c store.PathCommand) (*store.PathResult, error) {
	return s.svc.PathCommand(ctx, s.scope, key, c)
}
func (s partnerState) ChangeTemplate(ctx context.Context, c store.AccountTemplateCommand) (*store.AccountTemplateResult, error) {
	return s.db.ChangeAccountTemplate(ctx, s.scope, c)
}
func (s partnerState) SetRetention(ctx context.Context, key string, c store.RetentionPolicyCommand) (*store.RetentionResult, error) {
	return s.db.SetRetentionPolicy(ctx, s.scope, key, c)
}
func (s partnerState) SetBranding(ctx context.Context, in store.BrandingInput) (*store.Branding, error) {
	return s.db.SetBranding(ctx, s.scope, in)
}
func (s partnerState) Workflow(ctx context.Context, id string) (*store.Configuration, error) {
	return (&workflow.Service{Custody: s.svc}).Newest(ctx, s.scope, id)
}
func (s partnerState) DraftWorkflow(ctx context.Context, key string, r workflow.DraftRequest) (*workflow.Result, error) {
	return (&workflow.Service{Custody: s.svc}).Draft(ctx, s.scope, key, r)
}
func (s partnerState) Schedule(ctx context.Context, id string) (*store.ScheduleSummary, error) {
	return (&workflow.Service{Custody: s.svc}).NewestSchedule(ctx, s.scope, id)
}
func (s partnerState) PreviewSchedule(ctx context.Context, x workflow.ScheduleSelection) (*workflow.SchedulePreview, error) {
	return (&workflow.Service{Custody: s.svc}).PreviewSchedule(ctx, s.scope, x)
}
func (s partnerState) DraftSchedule(ctx context.Context, key string, r workflow.ScheduleDraftRequest) (*workflow.Result, error) {
	return (&workflow.Service{Custody: s.svc}).DraftSchedule(ctx, s.scope, key, r)
}

var planDigest = regexp.MustCompile(`^[0-9a-f]{64}$`)

// config-plan and config-apply: declarative partner configuration. Plan
// prints every declared folder, account template, retention policy and
// branding with what would change and the revision it found; apply makes
// exactly the plan named by -plan-sha256 and refuses if the partner changed
// since. Neither deletes anything the file does not name.
func runPartnerConfig(name string, args []string, stdout, stderr io.Writer) error {
	f := flag.NewFlagSet(name, flag.ContinueOnError)
	f.SetOutput(stderr)
	tenant := f.String("tenant", "", "tenant UUID")
	partner := f.String("partner", "", "partner UUID")
	dsn := f.String("dsn-file", ".private/pg-runtime.dsn", "protected runtime database reference")
	token := f.String("token-file", "", "protected credential of the configuring account")
	request := f.String("request-file", "", "the partner configuration (freightctl-partner-config/v1)")
	reviewed := f.String("plan-sha256", "", "config-apply: the plan_sha256 you reviewed")
	maxEntries := f.Int("namespace-max-entries", store.DefaultNamespaceEntries, "partner namespace entry bound for new folders")
	storage := f.String("storage", "", "existing private custody root; needed when the file names schedules, which are bound to the storage they read")
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() != 0 || !store.ValidID(*tenant) || !store.ValidID(*partner) || *token == "" || *request == "" || *maxEntries < 1 ||
		(name == "config-apply") != planDigest.MatchString(*reviewed) {
		return partnerconfig.ErrConfig
	}
	raw, err := secure.ReadSecret(*request, partnerconfig.MaxBytes+1)
	if err != nil {
		return err
	}
	config, err := partnerconfig.Decode(raw.Bytes)
	raw.Close()
	if err != nil {
		return err
	}
	if len(config.Schedules) > 0 && *storage == "" {
		return errors.Join(partnerconfig.ErrConfig, errors.New("a file naming schedules needs -storage: the custody root its schedules read from"))
	}
	credential, err := secure.ReadSecret(*token, 64)
	if err != nil {
		return err
	}
	scope := store.Scope{Tenant: *tenant, Partner: *partner, TokenHash: secure.Digest(credential.Bytes)}
	credential.Close()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	db, err := store.Open(ctx, *dsn)
	if err != nil {
		return err
	}
	defer db.Pool.Close()
	svc := &custody.Service{DB: db, NamespaceMaxEntries: *maxEntries}
	if *storage != "" {
		disk, err := custody.OpenExisting(*storage)
		if err != nil {
			return err
		}
		defer disk.Close()
		svc.Disk = disk
	}
	state := partnerState{db: db, svc: svc, scope: scope}
	out := json.NewEncoder(stdout)
	out.SetIndent("", "  ")
	if name == "config-plan" {
		plan, err := partnerconfig.MakePlan(ctx, state, config)
		if err != nil {
			return err
		}
		return out.Encode(plan)
	}
	report, err := partnerconfig.Apply(ctx, state, state, config, *reviewed)
	if report != nil {
		// After applying, the same file is planned again: a complete
		// apply leaves nothing pending.
		if err == nil {
			if after, perr := partnerconfig.MakePlan(ctx, state, config); perr == nil {
				out.Encode(map[string]any{"report": report, "pending_after": after.Pending, "plan_sha256_after": after.PlanSHA256})
				return nil
			}
		}
		out.Encode(map[string]any{"report": report})
	}
	if errors.Is(err, store.ErrRevision) {
		return errors.Join(partnerconfig.ErrPlanChanged, err)
	}
	return err
}

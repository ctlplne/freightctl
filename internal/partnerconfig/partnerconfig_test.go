package partnerconfig

import (
	"context"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/calendar"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/ctlplne/freightctl/internal/workflow"
)

// fake is a partner in memory that behaves like the guarded services:
// revisions advance, expected revisions are checked and keys replay.
type fake struct {
	entries   map[string]*store.PathEntry
	templates map[string]*store.AccountTemplate
	groups    map[string]*store.AccountGroup
	retention *store.RetentionPolicy
	rule      store.AccountInactivity
	links     store.LinkGrace
	// groupRules are the groups' own unused-accounts rules.
	groupRules map[string]store.AccountGroupInactivity
	branding   *store.Branding
	// workflows are each workflow's versions, oldest first; schedules the
	// same for schedules.
	workflows map[string][]store.Configuration
	schedules map[string][]store.ScheduleSummary
	keys      map[string]bool
	calls     []string
	fail      string
}

func newFake() *fake {
	return &fake{entries: map[string]*store.PathEntry{}, templates: map[string]*store.AccountTemplate{}, groups: map[string]*store.AccountGroup{}, keys: map[string]bool{},
		groupRules: map[string]store.AccountGroupInactivity{}}
}

func (f *fake) Stat(_ context.Context, p string) (*store.PathEntry, error) {
	if e, ok := f.entries[p]; ok {
		c := *e
		return &c, nil
	}
	return nil, store.ErrNotFound
}
func (f *fake) Templates(context.Context) ([]store.AccountTemplate, error) {
	var out []store.AccountTemplate
	for _, t := range f.templates {
		out = append(out, *t)
	}
	return out, nil
}
func (f *fake) Retention(context.Context) (*store.RetentionPolicy, error) { return f.retention, nil }
func (f *fake) Groups(context.Context) ([]store.AccountGroup, error) {
	var out []store.AccountGroup
	for _, g := range f.groups {
		out = append(out, *g)
	}
	return out, nil
}
func (f *fake) ChangeGroup(_ context.Context, c store.AccountGroupCommand) (*store.AccountGroupResult, error) {
	f.calls = append(f.calls, c.Operation+" group "+c.ID)
	cur := f.groups[c.ID]
	switch {
	case c.Operation == "create" && cur == nil:
		f.groups[c.ID] = &store.AccountGroup{ID: c.ID, Label: c.Group.Label, Members: c.Group.Members, State: "active", Revision: 1}
	case cur == nil || cur.Revision != c.ExpectedRevision:
		return nil, store.ErrRevision
	case c.Operation == "retire":
		cur.State, cur.Revision = "retired", cur.Revision+1
	default:
		cur.Label, cur.Members, cur.Revision = c.Group.Label, c.Group.Members, cur.Revision+1
	}
	return &store.AccountGroupResult{Group: *f.groups[c.ID]}, nil
}
func (f *fake) Branding(context.Context) (*store.Branding, error) {
	if f.branding == nil {
		return nil, store.ErrBrandingNotSet
	}
	return f.branding, nil
}
func (f *fake) PathCommand(_ context.Context, key string, c store.PathCommand) (*store.PathResult, error) {
	f.calls = append(f.calls, c.Operation+" "+c.Path+" "+key)
	if f.fail == "folder" {
		return nil, store.ErrForbidden
	}
	if f.keys[key] {
		return &store.PathResult{Entry: *f.entries[c.Path], Replayed: true}, nil
	}
	f.keys[key] = true
	switch c.Operation {
	case "mkdir":
		if _, ok := f.entries[c.Path]; ok {
			return nil, store.ErrExists
		}
		inherited := ""
		if parent, ok := f.entries[c.Path[:strings.LastIndex(c.Path, "/")]]; ok {
			inherited = parent.Group
		}
		f.entries[c.Path] = &store.PathEntry{Path: c.Path, Kind: "dir", Mode: *c.Mode, Revision: 1, Group: inherited}
	case "setstat":
		e := f.entries[c.Path]
		if c.ExpectedRevision == nil || *c.ExpectedRevision != e.Revision {
			return nil, store.ErrRevision
		}
		e.Mode, e.Revision = *c.Mode, e.Revision+1
		if c.Group != nil {
			e.Group = *c.Group
		}
	}
	return &store.PathResult{Entry: *f.entries[c.Path]}, nil
}
func (f *fake) ChangeTemplate(_ context.Context, c store.AccountTemplateCommand) (*store.AccountTemplateResult, error) {
	f.calls = append(f.calls, c.Operation+" template "+c.ID)
	cur := f.templates[c.ID]
	switch {
	case c.Operation == "create" && cur == nil:
		f.templates[c.ID] = &store.AccountTemplate{ID: c.ID, Label: c.Template.Label, Root: c.Template.Root, HomeFolders: c.Template.HomeFolders, Permissions: c.Template.Permissions, LifetimeDays: c.Template.LifetimeDays, State: "active", Revision: 1}
	case cur == nil || cur.Revision != c.ExpectedRevision:
		return nil, store.ErrRevision
	case c.Operation == "retire":
		cur.State, cur.Revision = "retired", cur.Revision+1
	default:
		cur.Label, cur.Root, cur.HomeFolders, cur.Permissions, cur.LifetimeDays, cur.Revision = c.Template.Label, c.Template.Root, c.Template.HomeFolders, c.Template.Permissions, c.Template.LifetimeDays, cur.Revision+1
	}
	return &store.AccountTemplateResult{Template: *f.templates[c.ID]}, nil
}
func (f *fake) SetRetention(_ context.Context, key string, c store.RetentionPolicyCommand) (*store.RetentionResult, error) {
	f.calls = append(f.calls, "retention "+key)
	rev := int64(0)
	if f.retention != nil {
		rev = f.retention.Revision
	}
	if c.ExpectedRevision != rev {
		return nil, store.ErrRevision
	}
	f.retention = &store.RetentionPolicy{Revision: rev + 1, MinimumSeconds: c.MinimumSeconds, ExpireAfterSeconds: c.ExpireAfterSeconds, ExpireRefusedAfterSeconds: c.ExpireRefusedAfterSeconds}
	return &store.RetentionResult{Policy: f.retention}, nil
}
func (f *fake) AccountInactivity(context.Context) (*store.AccountInactivity, error) {
	r := f.rule
	return &r, nil
}
func (f *fake) SetAccountInactivity(_ context.Context, c store.AccountInactivityCommand) (*store.AccountInactivityResult, error) {
	f.calls = append(f.calls, "account_inactivity")
	if c.ExpectedRevision != f.rule.Revision {
		return nil, store.ErrRevision
	}
	f.rule = store.AccountInactivity{InactiveDays: c.InactiveDays, Revision: f.rule.Revision + 1}
	r := f.rule
	return &store.AccountInactivityResult{Rule: r}, nil
}
func (f *fake) LinkGrace(context.Context) (*store.LinkGrace, error) {
	r := f.links
	return &r, nil
}
func (f *fake) SetLinkGrace(_ context.Context, c store.LinkGraceCommand) (*store.LinkGraceResult, error) {
	f.calls = append(f.calls, "link_grace")
	if c.ExpectedRevision != f.links.Revision {
		return nil, store.ErrRevision
	}
	f.links = store.LinkGrace{GraceDays: c.GraceDays, Revision: f.links.Revision + 1}
	r := f.links
	return &store.LinkGraceResult{Rule: r}, nil
}
func (f *fake) GroupInactivity(_ context.Context, group string) (*store.AccountGroupInactivity, error) {
	g, ok := f.groups[group]
	if !ok {
		return nil, store.ErrNotFound
	}
	r := f.groupRules[g.ID]
	r.GroupID = g.ID
	return &r, nil
}
func (f *fake) SetGroupInactivity(_ context.Context, group string, c store.AccountInactivityCommand) (*store.AccountGroupInactivityResult, error) {
	f.calls = append(f.calls, "account_group_inactivity")
	g, ok := f.groups[group]
	switch {
	case !ok:
		return nil, store.ErrNotFound
	case c.ExpectedRevision != f.groupRules[group].Revision:
		return nil, store.ErrRevision
	case c.InactiveDays != nil && g.State != "active":
		return nil, store.ErrState
	}
	f.groupRules[group] = store.AccountGroupInactivity{GroupID: group, InactiveDays: c.InactiveDays, Revision: f.groupRules[group].Revision + 1}
	return &store.AccountGroupInactivityResult{Rule: f.groupRules[group]}, nil
}
func (f *fake) Workflow(_ context.Context, id string) (*store.Configuration, error) {
	v := f.workflows[id]
	if len(v) == 0 {
		return nil, store.ErrNotFound
	}
	c := v[len(v)-1]
	return &c, nil
}

// DraftWorkflow drafts like the workflow service: after exactly the newest
// version, with the canonical hash, and a key that replays.
func (f *fake) DraftWorkflow(_ context.Context, key string, r workflow.DraftRequest) (*workflow.Result, error) {
	f.calls = append(f.calls, "draft "+r.ID+" "+key)
	if f.fail == "workflow" {
		return nil, store.ErrForbidden
	}
	v := f.workflows[r.ID]
	if f.keys[key] {
		raw, _ := json.Marshal(v[len(v)-1])
		return &workflow.Result{Resource: raw, Replayed: true}, nil
	}
	if len(v) == 0 || len(v) != r.ExpectedVersion {
		return nil, store.ErrRevision
	}
	data, hash, err := workflow.DefinitionHash(r.Definition)
	if err != nil {
		return nil, err
	}
	c := store.Configuration{ID: r.ID, Version: len(v) + 1, Definition: data, Hash: hash, State: "draft", Revision: 1}
	f.workflows[r.ID] = append(v, c)
	f.keys[key] = true
	raw, _ := json.Marshal(c)
	return &workflow.Result{Resource: raw}, nil
}

func (f *fake) Schedule(_ context.Context, id string) (*store.ScheduleSummary, error) {
	v := f.schedules[id]
	if len(v) == 0 {
		return nil, store.ErrNotFound
	}
	c := v[len(v)-1]
	return &c, nil
}

// PreviewSchedule hashes the selection, as the service hashes the
// definition it compiles; "Refused" in the name stands for a selection the
// service cannot draft now.
func (f *fake) PreviewSchedule(_ context.Context, x workflow.ScheduleSelection) (*workflow.SchedulePreview, error) {
	if x.Name == "Refused" {
		return nil, store.ErrState
	}
	return &workflow.SchedulePreview{Hash: digest(x)}, nil
}

func (f *fake) DraftSchedule(_ context.Context, key string, r workflow.ScheduleDraftRequest) (*workflow.Result, error) {
	f.calls = append(f.calls, "schedule "+r.ID+" "+key)
	v := f.schedules[r.ID]
	if len(v) == 0 || len(v) != r.ExpectedVersion || r.Hash != digest(r.Selection) {
		return nil, store.ErrRevision
	}
	c := store.ScheduleSummary{ID: r.ID, Version: len(v) + 1, Name: r.Selection.Name, Hash: r.Hash, State: "draft", Revision: 1}
	f.schedules[r.ID] = append(v, c)
	raw, _ := json.Marshal(workflow.ScheduleResource{Kind: "schedule", Schedule: c})
	return &workflow.Result{Resource: raw}, nil
}

func (f *fake) SetBranding(_ context.Context, in store.BrandingInput) (*store.Branding, error) {
	f.calls = append(f.calls, "branding")
	if f.fail == "branding" {
		return nil, store.ErrForbidden
	}
	rev := int64(0)
	if f.branding != nil {
		rev = f.branding.Revision
	}
	if in.ExpectedRevision != rev || !in.KeepLogo {
		return nil, store.ErrRevision
	}
	f.branding = &store.Branding{DisplayName: in.DisplayName, Accent: in.Accent, Message: in.Message, Revision: rev + 1}
	return f.branding, nil
}

const example = `{
  "schema": "freightctl-partner-config/v1",
  "folders": [{"path": "/partners/eu", "mode": "0770"}, {"path": "/partners", "mode": "750"}],
  "account_templates": [{"id": "3F2C8A10-5D4E-4B7A-9C1D-2E6F7A8B9C0D", "label": "Supplier", "namespace_root": "/partners", "home_folders": true, "permissions": ["write", "read", "list"], "lifetime_days": 30}],
  "retention": {"minimum_seconds": 86400, "expire_after_seconds": 2592000},
  "branding": {"display_name": "Acme Logistics", "accent": "#176249", "message": "Upload manifests here."}
}`

func TestDecodeRefusesEverythingItCannotApply(t *testing.T) {
	c, err := Decode([]byte(example))
	if err != nil || c.Folders[1].Mode != "0750" || c.AccountTemplates[0].ID != "3f2c8a10-5d4e-4b7a-9c1d-2e6f7a8b9c0d" || strings.Join(c.AccountTemplates[0].Permissions, ",") != "list,read,write" {
		t.Fatal(err, c)
	}
	swap := func(old, repl string) string { return strings.Replace(example, old, repl, 1) }
	for name, raw := range map[string]string{
		"unknown field":        swap(`"schema"`, `"extra": 1, "schema"`),
		"other schema":         swap("partner-config/v1", "partner-config/v2"),
		"text after":           example + " {}",
		"bad mode":             swap(`"0770"`, `"0780"`),
		"too wide a mode":      swap(`"0770"`, `"1777"`),
		"relative path":        swap(`"/partners/eu"`, `"partners/eu"`),
		"dot segments":         swap(`"/partners/eu"`, `"/partners/../eu"`),
		"the root":             swap(`"/partners/eu"`, `"/"`),
		"folder twice":         swap(`"/partners/eu"`, `"/partners"`),
		"no permissions":       swap(`["write", "read", "list"]`, `[]`),
		"unknown permission":   swap(`"write", "read"`, `"write", "sudo"`),
		"retired with fields":  swap(`"lifetime_days": 30}`, `"lifetime_days": 30, "retired": true}`),
		"expiry under an hour": swap(`"expire_after_seconds": 2592000`, `"expire_after_seconds": 60`),
		"refused files later":  swap(`"expire_after_seconds": 2592000`, `"expire_after_seconds": 2592000, "expire_refused_after_seconds": 2592001`),
		"pale accent":          swap(`"#176249"`, `"#f0f0f0"`),
		"template id":          swap(`"3F2C8A10-5D4E-4B7A-9C1D-2E6F7A8B9C0D"`, `"supplier"`),
	} {
		if _, err := Decode([]byte(raw)); !errors.Is(err, ErrConfig) {
			t.Errorf("%s: %v", name, err)
		}
	}
	twice := swap(`"lifetime_days": 30}]`, `"lifetime_days": 30}, {"id": "3f2c8a10-5d4e-4b7a-9c1d-2e6f7a8b9c0d", "retired": true}]`)
	if _, err := Decode([]byte(twice)); !errors.Is(err, ErrConfig) {
		t.Error("a template named twice", err)
	}
}

func TestPlanThenApplyMakesExactlyTheReviewedChangesOnce(t *testing.T) {
	ctx := context.Background()
	c, err := Decode([]byte(example))
	if err != nil {
		t.Fatal(err)
	}
	f := newFake()
	p, err := MakePlan(ctx, f, c)
	if err != nil || p.Pending != 5 || len(p.Changes) != 5 || p.Changes[0].Key != "/partners" || p.Changes[1].Key != "/partners/eu" {
		t.Fatal("plan", err, p)
	}
	again, _ := MakePlan(ctx, f, c)
	if again.PlanSHA256 != p.PlanSHA256 {
		t.Fatal("the same state planned twice gave two digests")
	}
	if _, err = Apply(ctx, f, f, c, strings.Repeat("0", 64)); !errors.Is(err, ErrPlanChanged) || len(f.calls) != 0 {
		t.Fatal("an unreviewed plan was applied", err, f.calls)
	}
	r, err := Apply(ctx, f, f, c, p.PlanSHA256)
	if err != nil || len(r.Outcomes) != 5 || r.Stopped != "" {
		t.Fatal("apply", err, r)
	}
	key := regexp.MustCompile(`^config-[0-9a-f]{24}-00[0-4]$`)
	if !key.MatchString(strings.Fields(f.calls[0])[2]) || f.calls[0] != "mkdir /partners "+"config-"+p.PlanSHA256[:24]+"-000" {
		t.Fatal("folder keys", f.calls)
	}
	if f.entries["/partners"].Mode != 0o750 || f.entries["/partners/eu"].Mode != 0o770 || f.retention.MinimumSeconds != 86400 || f.branding.DisplayName != "Acme Logistics" ||
		f.templates["3f2c8a10-5d4e-4b7a-9c1d-2e6f7a8b9c0d"].Revision != 1 {
		t.Fatal("state after apply", f)
	}
	done, err := MakePlan(ctx, f, c)
	if err != nil || done.Pending != 0 || len(done.Changes) != 5 {
		t.Fatal("a second plan still has changes", err, done)
	}
	calls := len(f.calls)
	if r, err = Apply(ctx, f, f, c, done.PlanSHA256); err != nil || len(r.Outcomes) != 0 || len(f.calls) != calls {
		t.Fatal("applying a plan with nothing to do changed something", err, r)
	}

	// Someone changes a folder and the branding outside the file.
	f.entries["/partners/eu"].Mode, f.entries["/partners/eu"].Revision = 0o700, 7
	f.branding.Message, f.branding.Revision = "changed by hand", 3
	if _, err = Apply(ctx, f, f, c, done.PlanSHA256); !errors.Is(err, ErrPlanChanged) {
		t.Fatal("a stale review was applied", err)
	}
	drift, _ := MakePlan(ctx, f, c)
	if drift.Pending != 2 || drift.Changes[1].Action != "update" || drift.Changes[1].ExpectedRevision != 7 || drift.Changes[3].Action != "update" || drift.Changes[3].ExpectedRevision != 3 {
		t.Fatal("drift plan", drift)
	}
	if _, err = Apply(ctx, f, f, c, drift.PlanSHA256); err != nil || f.entries["/partners/eu"].Mode != 0o770 || f.branding.Message != "Upload manifests here." {
		t.Fatal("drift apply", err)
	}
}

func TestPlanRefusesWhatCannotBeMadeAndStopsAtTheFirstRefusal(t *testing.T) {
	ctx := context.Background()
	f := newFake()
	orphan, _ := Decode([]byte(`{"schema":"freightctl-partner-config/v1","folders":[{"path":"/x/y","mode":"0770"}]}`))
	if _, err := MakePlan(ctx, f, orphan); !errors.Is(err, ErrConfig) || !strings.Contains(err.Error(), "parent /x") {
		t.Fatal("a folder without its parent", err)
	}
	f.entries["/x"] = &store.PathEntry{Path: "/x", Kind: "file", Revision: 1}
	if _, err := MakePlan(ctx, f, orphan); !errors.Is(err, ErrConfig) {
		t.Fatal("a folder below a file", err)
	}
	file, _ := Decode([]byte(`{"schema":"freightctl-partner-config/v1","folders":[{"path":"/x","mode":"0770"}]}`))
	if _, err := MakePlan(ctx, f, file); !errors.Is(err, ErrConfig) || !strings.Contains(err.Error(), "a file is at that path") {
		t.Fatal("a file where a folder is declared", err)
	}
	id := "9e8d7c6b-5a4f-4e3d-8c2b-1a0f9e8d7c6b"
	retire, _ := Decode([]byte(`{"schema":"freightctl-partner-config/v1","account_templates":[{"id":"` + id + `","retired":true}]}`))
	if _, err := MakePlan(ctx, f, retire); !errors.Is(err, ErrConfig) {
		t.Fatal("retiring a template that does not exist", err)
	}
	f.templates[id] = &store.AccountTemplate{ID: id, Label: "Old", Root: "/", Permissions: []string{"read"}, State: "active", Revision: 4}
	p, err := MakePlan(ctx, f, retire)
	if err != nil || p.Changes[0].Action != "retire" || p.Changes[0].ExpectedRevision != 4 {
		t.Fatal("retire plan", err, p)
	}
	if _, err = Apply(ctx, f, f, retire, p.PlanSHA256); err != nil || f.templates[id].State != "retired" {
		t.Fatal("retire", err)
	}
	revive, _ := Decode([]byte(`{"schema":"freightctl-partner-config/v1","account_templates":[{"id":"` + id + `","label":"Old","namespace_root":"/","permissions":["read"]}]}`))
	if _, err = MakePlan(ctx, f, revive); !errors.Is(err, ErrConfig) || !strings.Contains(err.Error(), "stays retired") {
		t.Fatal("reviving a retired template", err)
	}
	c, _ := Decode([]byte(example))
	g := newFake()
	g.fail = "branding"
	plan, _ := MakePlan(ctx, g, c)
	r, err := Apply(ctx, g, g, c, plan.PlanSHA256)
	if !errors.Is(err, store.ErrForbidden) || r == nil || len(r.Outcomes) != 3 || !strings.Contains(r.Stopped, "branding") || len(g.templates) != 0 {
		t.Fatal("apply did not stop at the first refusal", err, r)
	}
}

func TestGroupsArePlannedBeforeTheFoldersThatNameThem(t *testing.T) {
	ctx := context.Background()
	g, alice := "9e8d7c6b-5a4f-4e3d-8c2b-1a0f9e8d7c6b", "3f2c8a10-5d4e-4b7a-9c1d-2e6f7a8b9c0d"
	c, err := Decode([]byte(`{"schema":"freightctl-partner-config/v1",
 "account_groups":[{"id":"` + g + `","label":"Finance","members":["` + strings.ToUpper(alice) + `"]}],
 "folders":[{"path":"/finance","mode":"0770","group_id":"` + g + `"},{"path":"/finance/q1","mode":"0770"},{"path":"/open","mode":"0770","group_id":""}]}`))
	if err != nil || c.AccountGroups[0].Members[0] != alice {
		t.Fatal(err, c)
	}
	f := newFake()
	p, err := MakePlan(ctx, f, c)
	if err != nil || p.Changes[0].Resource != "account_group" || p.Changes[0].Action != "create" || p.Pending != 4 {
		t.Fatal("plan", err, p)
	}
	if _, err = Apply(ctx, f, f, c, p.PlanSHA256); err != nil {
		t.Fatal(err)
	}
	if f.entries["/finance"].Group != g || f.entries["/finance/q1"].Group != g || f.entries["/open"].Group != "" || f.groups[g].Members[0] != alice {
		t.Fatal("state", f.entries, f.groups)
	}
	if done, _ := MakePlan(ctx, f, c); done.Pending != 0 {
		t.Fatal("pending after apply", done)
	}
	f.entries["/finance"].Group, f.entries["/finance"].Revision = "", 9
	drift, _ := MakePlan(ctx, f, c)
	if drift.Pending != 1 || drift.Changes[1].ExpectedRevision != 9 {
		t.Fatal("a cleared group was not planned back", drift)
	}
	unknown, _ := Decode([]byte(`{"schema":"freightctl-partner-config/v1","folders":[{"path":"/x","mode":"0770","group_id":"` + alice + `"}]}`))
	if _, err = MakePlan(ctx, f, unknown); !errors.Is(err, ErrConfig) {
		t.Fatal("a folder named a group that does not exist", err)
	}
	if _, err = Decode([]byte(`{"schema":"freightctl-partner-config/v1","account_groups":[{"id":"` + g + `","label":"F","members":["nobody"]}]}`)); !errors.Is(err, ErrConfig) {
		t.Fatal("a member that is not an id", err)
	}
}

// The link rule must name grace_days, is bounded like the API, and is planned
// and applied against the revision it was found at.
func TestLinkRuleIsPlannedAndAppliedLikeAnyOtherSetting(t *testing.T) {
	ctx := context.Background()
	head := `{"schema":"` + Schema + `","link_grace":`
	for _, bad := range []string{`{}`, `{"grace_days":0}`, `{"grace_days":91}`, `{"grace_days":"7"}`, `{"grace_days":7,"extra":1}`, `{"days":7}`} {
		if _, err := Decode([]byte(head + bad + `}`)); err == nil {
			t.Fatal("decoded", bad)
		}
	}
	f := newFake()
	step := func(days, action string, revision int64) {
		t.Helper()
		c, err := Decode([]byte(head + `{"grace_days":` + days + `}}`))
		if err != nil {
			t.Fatal(err)
		}
		plan, err := MakePlan(ctx, f, c)
		if err != nil || len(plan.Changes) != 1 || plan.Changes[0].Resource != "link_grace" || plan.Changes[0].Action != action || plan.Changes[0].ExpectedRevision != revision {
			t.Fatal(days, plan, err)
		}
		if action == "unchanged" {
			return
		}
		if report, err := Apply(ctx, f, f, c, plan.PlanSHA256); err != nil || report.Outcomes[0].Revision != revision+1 {
			t.Fatal(days, report, err)
		}
	}
	step("null", "unchanged", 0)
	step("7", "create", 0)
	step("7", "unchanged", 1)
	step("30", "update", 1)
	step("null", "update", 2)
	if f.links.GraceDays != nil || f.links.Revision != 3 {
		t.Fatal(f.links)
	}
}

// TestUnusedAccountRuleIsPlannedAndAppliedLikeAnyOtherSetting proves the
// account_inactivity block must name inactive_days, is bounded like the
// API, plans create, unchanged and update against the revision it found,
// and applies exactly once, refusing a partner changed since the plan.
func TestUnusedAccountRuleIsPlannedAndAppliedLikeAnyOtherSetting(t *testing.T) {
	ctx := context.Background()
	head := `{"schema":"` + Schema + `","account_inactivity":`
	for _, bad := range []string{`{}`, `{"inactive_days":6}`, `{"inactive_days":3651}`, `{"inactive_days":"30"}`, `{"inactive_days":30,"extra":1}`, `{"days":30}`} {
		if _, err := Decode([]byte(head + bad + `}`)); err == nil {
			t.Fatal("decoded", bad)
		}
	}
	f := newFake()
	off, err := Decode([]byte(head + `{"inactive_days":null}}`))
	if err != nil {
		t.Fatal(err)
	}
	plan, err := MakePlan(ctx, f, off)
	if err != nil || plan.Pending != 0 || plan.Changes[0].Action != "unchanged" || plan.Changes[0].ExpectedRevision != 0 {
		t.Fatal("a rule never set and declared off", plan, err)
	}
	thirty, err := Decode([]byte(head + `{"inactive_days":30}}`))
	if err != nil {
		t.Fatal(err)
	}
	plan, err = MakePlan(ctx, f, thirty)
	if err != nil || plan.Pending != 1 || plan.Changes[0].Resource != "account_inactivity" || plan.Changes[0].Action != "create" {
		t.Fatal("turning the rule on", plan, err)
	}
	report, err := Apply(ctx, f, f, thirty, plan.PlanSHA256)
	if err != nil || report.Outcomes[0].Revision != 1 || f.rule.InactiveDays == nil || *f.rule.InactiveDays != 30 {
		t.Fatal("apply", report, err, f.rule)
	}
	if again, err := MakePlan(ctx, f, thirty); err != nil || again.Pending != 0 {
		t.Fatal("the applied rule is not unchanged", again, err)
	}
	sixty, _ := Decode([]byte(head + `{"inactive_days":60}}`))
	plan, err = MakePlan(ctx, f, sixty)
	if err != nil || plan.Changes[0].Action != "update" || plan.Changes[0].ExpectedRevision != 1 {
		t.Fatal("changing the days", plan, err)
	}
	// Another manager turns the rule off before the reviewed plan is applied.
	f.rule = store.AccountInactivity{Revision: 2}
	if _, err = Apply(ctx, f, f, sixty, plan.PlanSHA256); !errors.Is(err, ErrPlanChanged) {
		t.Fatal("applied over a changed rule", err)
	}
	if f.rule.InactiveDays != nil || f.rule.Revision != 2 {
		t.Fatal("the changed rule was overwritten", f.rule)
	}
}

// A group's own unused-accounts rule (docs/account-inactivity.md) is
// declared with the group, planned after the groups so a group the file
// creates exists first, applied with its expected revision, and unchanged
// once applied. A retired group declares none, and a rule changed by
// another manager after the review stops the apply.
func TestGroupUnusedAccountRuleIsPlannedAfterItsGroup(t *testing.T) {
	ctx := context.Background()
	g := "9e8d7c6b-5a4f-4e3d-8c2b-1a0f9e8d7c6b"
	group := func(rule string) string {
		return `{"schema":"freightctl-partner-config/v1","account_groups":[{"id":"` + g + `","label":"Contractors","account_inactivity":` + rule + `}]}`
	}
	for _, bad := range []string{
		group(`{}`), group(`{"inactive_days":6}`), group(`{"inactive_days":3651}`), group(`{"inactive_days":30,"extra":1}`),
		`{"schema":"freightctl-partner-config/v1","account_groups":[{"id":"` + g + `","retired":true,"account_inactivity":{"inactive_days":null}}]}`,
	} {
		if _, err := Decode([]byte(bad)); !errors.Is(err, ErrConfig) {
			t.Fatal("decoded", bad, err)
		}
	}
	f := newFake()
	thirty, err := Decode([]byte(group(`{"inactive_days":30}`)))
	if err != nil {
		t.Fatal(err)
	}
	p, err := MakePlan(ctx, f, thirty)
	if err != nil || p.Pending != 2 || p.Changes[0].Resource != "account_group" || p.Changes[0].Action != "create" ||
		p.Changes[1].Resource != "account_group_inactivity" || p.Changes[1].Action != "create" || p.Changes[1].Key != g {
		t.Fatal("plan", err, p)
	}
	report, err := Apply(ctx, f, f, thirty, p.PlanSHA256)
	if err != nil || len(report.Outcomes) != 2 || report.Outcomes[1].Revision != 1 || *f.groupRules[g].InactiveDays != 30 ||
		strings.Join(f.calls, ";") != "create group "+g+";account_group_inactivity" {
		t.Fatal("apply", err, report, f.calls)
	}
	if again, err := MakePlan(ctx, f, thirty); err != nil || again.Pending != 0 || again.Changes[1].ExpectedRevision != 1 {
		t.Fatal("the applied rule is not unchanged", again, err)
	}
	// Turning it off is an update of revision 1; another manager's change
	// after the review stops the apply.
	off, _ := Decode([]byte(group(`{"inactive_days":null}`)))
	p, err = MakePlan(ctx, f, off)
	if err != nil || p.Pending != 1 || p.Changes[1].Action != "update" || p.Changes[1].ExpectedRevision != 1 {
		t.Fatal("turn off", err, p)
	}
	sixty := 60
	f.groupRules[g] = store.AccountGroupInactivity{GroupID: g, InactiveDays: &sixty, Revision: 2}
	if _, err = Apply(ctx, f, f, off, p.PlanSHA256); !errors.Is(err, ErrPlanChanged) || *f.groupRules[g].InactiveDays != 60 {
		t.Fatal("applied over a changed group rule", err)
	}
	// A group declared without a rule leaves its rule alone.
	plain, _ := Decode([]byte(`{"schema":"freightctl-partner-config/v1","account_groups":[{"id":"` + g + `","label":"Contractors"}]}`))
	if p, err = MakePlan(ctx, f, plain); err != nil || len(p.Changes) != 1 || p.Pending != 0 {
		t.Fatal("a group without a declared rule", err, p)
	}
}

// Workflow definitions live in the file beside the rest of the floor plan.
// A definition that differs from the newest version is planned as a draft
// of a new version after exactly that version, applied as that draft and
// nothing more (it is not approved), and then planned unchanged. An
// unknown workflow, a definition drafting would refuse and a workflow
// named twice are refused.
func TestWorkflowDefinitionsArePlannedAsDraftsOfNewVersions(t *testing.T) {
	ctx := context.Background()
	const id = "6f1c2b3a-4d5e-4f60-8a7b-9c0d1e2f3a4b"
	connection := workflow.Reference{ID: "7a8b9c0d-1e2f-4a3b-8c4d-5e6f7a8b9c0d", Version: 1, Hash: strings.Repeat("a", 64)}
	definition := func(file string) workflow.Definition {
		return workflow.Definition{Schema: 1, Name: "settlement", Steps: []workflow.Step{{ID: "send", Kind: "sftp.deliver", Connection: connection, Filename: file}}}
	}
	file := func(id string, d any) []byte {
		raw, err := json.Marshal(map[string]any{"schema": Schema, "workflows": []map[string]any{{"id": id, "definition": d}}})
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	f := newFake()
	first, firstHash, err := workflow.DefinitionHash(definition("first.csv"))
	if err != nil {
		t.Fatal(err)
	}
	f.workflows = map[string][]store.Configuration{id: {{ID: id, Version: 1, Definition: first, Hash: firstHash, State: "approved", Revision: 2}}}

	c, err := Decode(file(strings.ToUpper(id), definition("changed.csv")))
	if err != nil || c.Workflows[0].ID != id {
		t.Fatal("decode", err)
	}
	_, changedHash, _ := workflow.DefinitionHash(definition("changed.csv"))
	p, err := MakePlan(ctx, f, c)
	if err != nil || p.Pending != 1 || len(p.Changes) != 1 {
		t.Fatal("plan", err, p)
	}
	ch := p.Changes[0]
	from, _ := ch.From.(map[string]any)
	to, _ := ch.To.(map[string]string)
	if ch.Resource != "workflow" || ch.Key != id || ch.Action != "draft" || ch.ExpectedRevision != 1 || from["version"] != 1 || from["definition_hash"] != firstHash ||
		from["state"] != "approved" || to["definition_hash"] != changedHash {
		t.Fatalf("the workflow change: %+v", ch)
	}
	r, err := Apply(ctx, f, f, c, p.PlanSHA256)
	if err != nil || len(r.Outcomes) != 1 || r.Outcomes[0].Result != "applied" || r.Outcomes[0].Revision != 2 {
		t.Fatal("apply", err, r)
	}
	if v := f.workflows[id]; len(v) != 2 || v[1].State != "draft" || v[1].Hash != changedHash || v[0].State != "approved" {
		t.Fatalf("after apply: %+v", v)
	}
	done, err := MakePlan(ctx, f, c)
	if err != nil || done.Pending != 0 || done.Changes[0].Action != "unchanged" || done.Changes[0].ExpectedRevision != 2 {
		t.Fatal("a second plan", err, done)
	}

	for name, raw := range map[string][]byte{
		"a definition drafting refuses": file(id, map[string]any{"schema": 1, "name": "settlement", "steps": []any{}}),
		"a mixed-case key":              []byte(strings.Replace(string(file(id, definition("first.csv"))), `"name"`, `"Name"`, 1)),
		"no definition":                 []byte(`{"schema":"` + Schema + `","workflows":[{"id":"` + id + `"}]}`),
		"a workflow named twice":        []byte(`{"schema":"` + Schema + `","workflows":[{"id":"` + id + `","definition":` + string(first) + `},{"id":"` + id + `","definition":` + string(first) + `}]}`),
	} {
		if _, err := Decode(raw); !errors.Is(err, ErrConfig) {
			t.Errorf("%s: %v", name, err)
		}
	}
	unknown, err := Decode(file("0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d", definition("first.csv")))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = MakePlan(ctx, f, unknown); !errors.Is(err, ErrConfig) || !strings.Contains(err.Error(), "workflow-draft") {
		t.Fatal("an unknown workflow", err)
	}
}

// Schedule selections take the same path: previewed as drafting would,
// planned as a draft when the hash differs from the newest version's,
// applied as exactly that draft with the previewed hash, then unchanged. A
// selection the service cannot draft now and an unknown schedule are
// refused before anything is applied.
func TestScheduleSelectionsArePlannedAsDraftsOfNewVersions(t *testing.T) {
	ctx := context.Background()
	const id = "1b2c3d4e-5f60-4a7b-8c9d-0e1f2a3b4c5d"
	f := newFake()
	start := time.Date(2026, 12, 21, 2, 0, 0, 0, time.UTC)
	selection := func(name string, catchUp int) workflow.ScheduleSelection {
		return workflow.ScheduleSelection{Name: name, Workflow: workflow.Reference{ID: "6f1c2b3a-4d5e-4f60-8a7b-9c0d1e2f3a4b", Version: 1, Hash: strings.Repeat("a", 64)},
			Source:   workflow.ScheduleSourceSelection{Directory: "/payroll", Pattern: "*.csv"},
			Calendar: calendar.Selection{Zone: "UTC", Start: start, End: start.AddDate(1, 0, 0), Times: []string{"02:00:00"}, Weekdays: []int{1, 2, 3, 4, 5}, Holidays: []string{}, Gap: "skip", Fold: "both"},
			Missed:   "all", CatchUp: catchUp, MaxActive: 2, MaxFiles: 10, Deadline: 600, Grace: 60, ExpectedAuthority: 1}
	}
	file := func(id string, x any) []byte {
		raw, err := json.Marshal(map[string]any{"schema": Schema, "schedules": []map[string]any{{"id": id, "selection": x}}})
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	old, err := Decode(file(id, selection("Nightly settlement", 4)))
	if err != nil {
		t.Fatal("decode", err)
	}
	first, _ := scheduleSelection(old.Schedules[0])
	f.schedules = map[string][]store.ScheduleSummary{id: {{ID: id, Version: 1, Hash: digest(first), State: "active", Revision: 2}}}
	if p, err := MakePlan(ctx, f, old); err != nil || p.Pending != 0 || p.Changes[0].Action != "unchanged" {
		t.Fatal("the same selection", err, p)
	}
	c, err := Decode(file(id, selection("Nightly settlement", 1)))
	if err != nil {
		t.Fatal(err)
	}
	p, err := MakePlan(ctx, f, c)
	if err != nil || p.Pending != 1 || p.Changes[0].Resource != "schedule" || p.Changes[0].Action != "draft" || p.Changes[0].ExpectedRevision != 1 {
		t.Fatal("plan", err, p)
	}
	r, err := Apply(ctx, f, f, c, p.PlanSHA256)
	if err != nil || len(r.Outcomes) != 1 || r.Outcomes[0].Revision != 2 {
		t.Fatal("apply", err, r)
	}
	if v := f.schedules[id]; len(v) != 2 || v[1].State != "draft" || v[0].State != "active" {
		t.Fatalf("after apply: %+v", v)
	}
	if done, err := MakePlan(ctx, f, c); err != nil || done.Pending != 0 {
		t.Fatal("a second plan", err, done)
	}
	refused, err := Decode(file(id, selection("Refused", 1)))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = MakePlan(ctx, f, refused); !errors.Is(err, ErrConfig) || !strings.Contains(err.Error(), "cannot be drafted now") {
		t.Fatal("a selection that cannot be drafted", err)
	}
	unknown, err := Decode(file("0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d", selection("Nightly settlement", 1)))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = MakePlan(ctx, f, unknown); !errors.Is(err, ErrConfig) || !strings.Contains(err.Error(), "workflow-schedule-draft") {
		t.Fatal("an unknown schedule", err)
	}
	if _, err = Decode(file(id, map[string]any{"name": "Nightly settlement"})); !errors.Is(err, ErrConfig) {
		t.Fatal("an incomplete selection", err)
	}
}

// TestTheLimitForRefusedFilesIsPartOfTheRetentionPolicy: changing only that
// limit is a change, applying it saves it, and leaving it out takes it away.
func TestTheLimitForRefusedFilesIsPartOfTheRetentionPolicy(t *testing.T) {
	month, week := int64(2592000), int64(604800)
	f := &fake{retention: &store.RetentionPolicy{Revision: 4, MinimumSeconds: 86400, ExpireAfterSeconds: &month}}
	plan := func(retention string) (*Config, *Plan) {
		t.Helper()
		c, err := Decode([]byte(`{"schema": "freightctl-partner-config/v1", "retention": ` + retention + `}`))
		if err != nil {
			t.Fatal(err)
		}
		p, err := MakePlan(t.Context(), f, c)
		if err != nil {
			t.Fatal(err)
		}
		return c, p
	}
	with := `{"minimum_seconds": 86400, "expire_after_seconds": 2592000, "expire_refused_after_seconds": 604800}`
	c, p := plan(with)
	if len(p.Changes) != 1 || p.Changes[0].Action != "update" || p.Changes[0].ExpectedRevision != 4 {
		t.Fatalf("%+v", p.Changes)
	}
	if _, err := Apply(t.Context(), f, f, c, p.PlanSHA256); err != nil || f.retention.ExpireRefusedAfterSeconds == nil || *f.retention.ExpireRefusedAfterSeconds != week {
		t.Fatal("the limit was not saved", f.retention, err)
	}
	if _, p = plan(with); p.Changes[0].Action != "unchanged" {
		t.Fatalf("%+v", p.Changes)
	}
	if _, p = plan(`{"minimum_seconds": 86400, "expire_after_seconds": 2592000}`); p.Changes[0].Action != "update" {
		t.Fatalf("%+v", p.Changes)
	}
}

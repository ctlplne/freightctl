// Package partnerconfig is declarative configuration for one partner: a
// file that says which folders (with their modes), account templates,
// retention policy, unused-account rule, branding, workflow definitions and
// schedule selections the partner should have. Think of it as a
// floor plan. Plan walks the building and lists every change needed to
// match the floor plan, each naming the exact revision it found; Apply
// makes exactly that reviewed list through the ordinary guarded services,
// and refuses if anything changed since the plan was read.
//
// The file only adds or changes what it names. A folder, template or
// setting it does not mention is left alone, and nothing is ever deleted:
// retiring a template is the only removal, and it must be written down.
package partnerconfig

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/ctlplne/freightctl/internal/vpath"
	"github.com/ctlplne/freightctl/internal/workflow"
)

const (
	Schema       = "freightctl-partner-config/v1"
	MaxBytes     = 256 << 10
	MaxFolders   = 200
	MaxTemplates = 100
	MaxGroups    = 100
	MaxWorkflows = 50
	MaxSchedules = 50
)

var (
	ErrConfig      = errors.New("invalid partner configuration")
	ErrPlanChanged = errors.New("the partner changed since this plan was made; plan again and review it")
)

// Config is the declared state of one partner.
type Config struct {
	Schema           string     `json:"schema"`
	AccountGroups    []Group    `json:"account_groups,omitempty"`
	Folders          []Folder   `json:"folders,omitempty"`
	AccountTemplates []Template `json:"account_templates,omitempty"`
	Retention        *Retention `json:"retention,omitempty"`
	// AccountInactivity is the partner's unused-account rule
	// (docs/account-inactivity.md).
	AccountInactivity *AccountInactivity `json:"account_inactivity,omitempty"`
	// LinkGrace is how long links outlast their creator's sign-in
	// (docs/link-grace.md).
	LinkGrace *LinkGrace `json:"link_grace,omitempty"`
	Branding  *Branding  `json:"branding,omitempty"`
	// Workflows are existing workflows by ID with the definition their
	// newest version should hold, so workflow definitions can live in Git
	// beside the rest of the floor plan.
	Workflows []Workflow `json:"workflows,omitempty"`
	// Schedules are existing schedules by ID with the selection their
	// newest version should hold.
	Schedules []Schedule `json:"schedules,omitempty"`
}

// Schedule names an existing schedule and the selection
// (docs/scheduled-workflows.md) its newest version should hold. As with
// workflows, a different selection is drafted as a new version, and
// activating it stays a separate decision. A schedule is created once with
// workflow-schedule-draft, which gives it its ID.
type Schedule struct {
	ID        string          `json:"id"`
	Selection json.RawMessage `json:"selection"`
}

// Workflow names an existing workflow and the definition (docs/workflows.md)
// its newest version should hold. A different definition is drafted as a
// new version; approving it stays a separate, ordinary decision, so a file
// never approves, revokes or runs anything. A workflow is created once with
// workflow-draft, which gives it its ID.
type Workflow struct {
	ID         string          `json:"id"`
	Definition json.RawMessage `json:"definition"`
}

// AccountInactivity stops accounts nobody has used for InactiveDays (7 to
// 3,650); null keeps the rule off. The field must be written out, so a file
// that forgot it cannot turn the rule off by accident.
type AccountInactivity struct {
	InactiveDays *int `json:"inactive_days"`
}

func (a *AccountInactivity) UnmarshalJSON(b []byte) error {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(b, &raw); err != nil {
		return err
	}
	if len(raw) != 1 || raw["inactive_days"] == nil {
		return errors.New("account_inactivity names exactly inactive_days (null keeps the rule off)")
	}
	return json.Unmarshal(raw["inactive_days"], &a.InactiveDays)
}

// LinkGrace keeps links working GraceDays (1 to 90) after their creator's
// latest sign-in; null keeps the rule off. Like inactive_days it must be
// written out.
type LinkGrace struct {
	GraceDays *int `json:"grace_days"`
}

func (l *LinkGrace) UnmarshalJSON(b []byte) error {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(b, &raw); err != nil {
		return err
	}
	if len(raw) != 1 || raw["grace_days"] == nil {
		return errors.New("link_grace names exactly grace_days (null keeps the rule off)")
	}
	return json.Unmarshal(raw["grace_days"], &l.GraceDays)
}

// Folder is a folder that must exist with this mode (octal, such as
// "0770": owner, then every other account of the partner).
type Folder struct {
	Path string `json:"path"`
	Mode string `json:"mode"`
	// Group, when given, is the account group the folder names ("" for
	// none); when omitted the folder keeps whatever group it has.
	Group *string `json:"group_id,omitempty"`
}

// Group is an account group by its ID: its label and members (account
// IDs). Retired: true retires it. AccountInactivity, when given, is the
// group's own, stricter unused-accounts rule (docs/account-inactivity.md):
// inactive_days, or null to keep it off; an account stops at the earliest
// date its rules give.
type Group struct {
	ID                string             `json:"id"`
	Label             string             `json:"label,omitempty"`
	Members           []string           `json:"members,omitempty"`
	Retired           bool               `json:"retired,omitempty"`
	AccountInactivity *AccountInactivity `json:"account_inactivity,omitempty"`
}

// Template is an account template by its ID. Retired: true retires it.
type Template struct {
	ID           string   `json:"id"`
	Label        string   `json:"label,omitempty"`
	Root         string   `json:"namespace_root,omitempty"`
	HomeFolders  bool     `json:"home_folders,omitempty"`
	Permissions  []string `json:"permissions,omitempty"`
	LifetimeDays *int     `json:"lifetime_days,omitempty"`
	Group        string   `json:"group_id,omitempty"`
	Retired      bool     `json:"retired,omitempty"`
}

type Retention struct {
	MinimumSeconds            int64  `json:"minimum_seconds"`
	ExpireAfterSeconds        *int64 `json:"expire_after_seconds"`
	ExpireRefusedAfterSeconds *int64 `json:"expire_refused_after_seconds,omitempty"`
}

// Branding is the partner's name, accent and message. A logo is set with
// branding-set; the configuration keeps whatever logo is there.
type Branding struct {
	DisplayName string `json:"display_name"`
	Accent      string `json:"accent"`
	Message     string `json:"message"`
}

// Change is one step of a plan. ExpectedRevision is the revision the plan
// found (0 when creating); Apply sends it, so a resource changed in the
// meantime is refused instead of overwritten.
type Change struct {
	Resource         string `json:"resource"`
	Key              string `json:"key"`
	Action           string `json:"action"`
	ExpectedRevision int64  `json:"expected_revision"`
	From             any    `json:"from,omitempty"`
	To               any    `json:"to,omitempty"`
}

// Plan lists every declared resource, changed or not. PlanSHA256 covers
// the configuration and every change with its expected revision, so a plan
// read against a different partner state has a different digest.
type Plan struct {
	Schema       string   `json:"schema"`
	ConfigSHA256 string   `json:"config_sha256"`
	Changes      []Change `json:"changes"`
	Pending      int      `json:"pending"`
	PlanSHA256   string   `json:"plan_sha256"`
}

// Outcome is what Apply did for one change.
type Outcome struct {
	Index    int    `json:"index"`
	Resource string `json:"resource"`
	Key      string `json:"key"`
	Action   string `json:"action"`
	Result   string `json:"result"`
	Revision int64  `json:"revision,omitempty"`
}

type Report struct {
	PlanSHA256 string    `json:"plan_sha256"`
	Outcomes   []Outcome `json:"outcomes"`
	Stopped    string    `json:"stopped,omitempty"`
}

// State reads the partner as the configuring account sees it.
type State interface {
	Stat(ctx context.Context, path string) (*store.PathEntry, error)
	Templates(ctx context.Context) ([]store.AccountTemplate, error)
	Groups(ctx context.Context) ([]store.AccountGroup, error)
	Retention(ctx context.Context) (*store.RetentionPolicy, error)
	AccountInactivity(ctx context.Context) (*store.AccountInactivity, error)
	GroupInactivity(ctx context.Context, group string) (*store.AccountGroupInactivity, error)
	LinkGrace(ctx context.Context) (*store.LinkGrace, error)
	Branding(ctx context.Context) (*store.Branding, error)
	// Workflow is the workflow's newest version, whatever its state.
	Workflow(ctx context.Context, id string) (*store.Configuration, error)
	// Schedule is the schedule's newest version, whatever its state, and
	// PreviewSchedule what drafting a selection would make, without
	// drafting it.
	Schedule(ctx context.Context, id string) (*store.ScheduleSummary, error)
	PreviewSchedule(ctx context.Context, x workflow.ScheduleSelection) (*workflow.SchedulePreview, error)
}

// Effects are the ordinary guarded services Apply uses.
type Effects interface {
	PathCommand(ctx context.Context, key string, c store.PathCommand) (*store.PathResult, error)
	ChangeTemplate(ctx context.Context, c store.AccountTemplateCommand) (*store.AccountTemplateResult, error)
	ChangeGroup(ctx context.Context, c store.AccountGroupCommand) (*store.AccountGroupResult, error)
	SetRetention(ctx context.Context, key string, c store.RetentionPolicyCommand) (*store.RetentionResult, error)
	SetAccountInactivity(ctx context.Context, c store.AccountInactivityCommand) (*store.AccountInactivityResult, error)
	SetGroupInactivity(ctx context.Context, group string, c store.AccountInactivityCommand) (*store.AccountGroupInactivityResult, error)
	SetLinkGrace(ctx context.Context, c store.LinkGraceCommand) (*store.LinkGraceResult, error)
	SetBranding(ctx context.Context, in store.BrandingInput) (*store.Branding, error)
	DraftWorkflow(ctx context.Context, key string, r workflow.DraftRequest) (*workflow.Result, error)
	DraftSchedule(ctx context.Context, key string, r workflow.ScheduleDraftRequest) (*workflow.Result, error)
}

func problem(format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{ErrConfig}, args...)...)
}

// ParseMode reads an octal folder mode such as "0770".
func ParseMode(s string) (uint32, bool) {
	if len(s) < 3 || len(s) > 4 || (len(s) == 4 && s[0] != '0') {
		return 0, false
	}
	m, err := strconv.ParseUint(s, 8, 32)
	return uint32(m), err == nil && m <= 0o777
}

func modeText(m uint32) string { return fmt.Sprintf("%04o", m) }

// Decode reads a configuration strictly: one JSON value, known fields
// only, the v1 schema, canonical folder paths, octal modes, no folder or
// template named twice, and templates and settings that would be accepted
// when saved.
func Decode(raw []byte) (*Config, error) {
	if len(raw) > MaxBytes {
		return nil, problem("the file is larger than %d KiB", MaxBytes>>10)
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	var c Config
	if err := d.Decode(&c); err != nil {
		return nil, problem("not a partner configuration: %v", err)
	}
	if _, err := d.Token(); !errors.Is(err, io.EOF) {
		return nil, problem("text after the configuration")
	}
	if c.Schema != Schema {
		return nil, problem("schema must be %q", Schema)
	}
	if len(c.Folders) > MaxFolders || len(c.AccountTemplates) > MaxTemplates || len(c.AccountGroups) > MaxGroups || len(c.Workflows) > MaxWorkflows || len(c.Schedules) > MaxSchedules {
		return nil, problem("at most %d folders, %d templates, %d groups, %d workflows and %d schedules", MaxFolders, MaxTemplates, MaxGroups, MaxWorkflows, MaxSchedules)
	}
	schedules := map[string]bool{}
	for i, sc := range c.Schedules {
		sc.ID = strings.ToLower(sc.ID)
		if !store.ValidID(sc.ID) {
			return nil, problem("schedule %d: id must be a UUID", i+1)
		}
		if schedules[sc.ID] {
			return nil, problem("schedule %s is named twice", sc.ID)
		}
		schedules[sc.ID] = true
		if _, err := scheduleSelection(sc); err != nil {
			return nil, problem("schedule %s: not a valid schedule selection (docs/scheduled-workflows.md): %v", sc.ID, err)
		}
		c.Schedules[i] = sc
	}
	flows := map[string]bool{}
	for i, w := range c.Workflows {
		w.ID = strings.ToLower(w.ID)
		if !store.ValidID(w.ID) {
			return nil, problem("workflow %d: id must be a UUID", i+1)
		}
		if flows[w.ID] {
			return nil, problem("workflow %s is named twice", w.ID)
		}
		flows[w.ID] = true
		if _, _, err := workflowDefinition(w); err != nil {
			return nil, problem("workflow %s: not a valid workflow definition (docs/workflows.md): %v", w.ID, err)
		}
		c.Workflows[i] = w
	}
	groups := map[string]bool{}
	for i, g := range c.AccountGroups {
		g.ID = strings.ToLower(g.ID)
		if !store.ValidID(g.ID) {
			return nil, problem("group %d: id must be a UUID", i+1)
		}
		if groups[g.ID] {
			return nil, problem("group %s is named twice", g.ID)
		}
		groups[g.ID] = true
		if g.Retired {
			if g.Label != "" || len(g.Members) > 0 || g.AccountInactivity != nil {
				return nil, problem("group %s: a retired group lists only its id and retired", g.ID)
			}
		} else {
			in, err := store.NormalizeGroupInput(store.AccountGroupInput{Label: g.Label, Members: append([]string{}, g.Members...)})
			if err != nil {
				return nil, problem("group %s: not a valid group (label 1 to 64 characters, members are account ids, each once)", g.ID)
			}
			g.Members = in.Members
			if a := g.AccountInactivity; a != nil && a.InactiveDays != nil && (*a.InactiveDays < store.MinInactiveDays || *a.InactiveDays > store.MaxInactiveDays) {
				return nil, problem("group %s: account_inactivity inactive_days %d to %d, or null to keep it off", g.ID, store.MinInactiveDays, store.MaxInactiveDays)
			}
		}
		c.AccountGroups[i] = g
	}
	seen := map[string]bool{}
	for i, f := range c.Folders {
		p, err := vpath.Canonical(f.Path)
		if err != nil || p != f.Path || p == "/" || vpath.ControlPath(p) {
			return nil, problem("folder %d: %q is not a canonical folder below /", i+1, f.Path)
		}
		m, ok := ParseMode(f.Mode)
		if !ok {
			return nil, problem("folder %s: mode %q is not an octal mode such as \"0770\"", f.Path, f.Mode)
		}
		if seen[p] {
			return nil, problem("folder %s is named twice", p)
		}
		seen[p] = true
		c.Folders[i].Mode = modeText(m)
		if f.Group != nil {
			g := strings.ToLower(*f.Group)
			if g != "" && !store.ValidID(g) {
				return nil, problem("folder %s: group_id must be a UUID or empty", f.Path)
			}
			c.Folders[i].Group = &g
		}
	}
	ids := map[string]bool{}
	for i, t := range c.AccountTemplates {
		t.ID = strings.ToLower(t.ID)
		if !store.ValidID(t.ID) {
			return nil, problem("template %d: id must be a UUID", i+1)
		}
		if ids[t.ID] {
			return nil, problem("template %s is named twice", t.ID)
		}
		ids[t.ID] = true
		if t.Retired {
			if t.Label != "" || t.Root != "" || t.HomeFolders || len(t.Permissions) > 0 || t.LifetimeDays != nil || t.Group != "" {
				return nil, problem("template %s: a retired template lists only its id and retired", t.ID)
			}
		} else {
			in, err := store.NormalizeTemplateInput(store.AccountTemplateInput{Label: t.Label, Root: t.Root, HomeFolders: t.HomeFolders, Permissions: t.Permissions, LifetimeDays: t.LifetimeDays, Group: t.Group})
			if err != nil {
				return nil, problem("template %s: not a valid template (label 1 to 64 characters, canonical folder, known permissions, lifetime 1 to 3,650 days)", t.ID)
			}
			t.Permissions, t.Group = in.Permissions, in.Group
		}
		c.AccountTemplates[i] = t
	}
	if r := c.Retention; r != nil && !store.ValidRetentionCommand(store.RetentionPolicyCommand{MinimumSeconds: r.MinimumSeconds, ExpireAfterSeconds: r.ExpireAfterSeconds, ExpireRefusedAfterSeconds: r.ExpireRefusedAfterSeconds}) {
		return nil, problem("retention: minimum 0 to 10 years; each expiry at least one hour and at least the minimum, and refused files no later than all files")
	}
	if a := c.AccountInactivity; a != nil && a.InactiveDays != nil && (*a.InactiveDays < store.MinInactiveDays || *a.InactiveDays > store.MaxInactiveDays) {
		return nil, problem("account_inactivity: inactive_days %d to %d, or null to keep the rule off", store.MinInactiveDays, store.MaxInactiveDays)
	}
	if l := c.LinkGrace; l != nil && l.GraceDays != nil && (*l.GraceDays < store.MinLinkGraceDays || *l.GraceDays > store.MaxLinkGraceDays) {
		return nil, problem("link_grace: grace_days %d to %d, or null to keep the rule off", store.MinLinkGraceDays, store.MaxLinkGraceDays)
	}
	if b := c.Branding; b != nil {
		if err := store.ValidBrandingInput(store.BrandingInput{DisplayName: b.DisplayName, Accent: b.Accent, Message: b.Message, KeepLogo: true}); err != nil {
			return nil, problem("branding: %v", err)
		}
	}
	return &c, nil
}

// workflowDefinition reads a declared definition as strictly as drafting
// does (no duplicate or mixed-case keys, the same bounds) and returns it
// with the hash its version would have.
func workflowDefinition(w Workflow) (workflow.Definition, string, error) {
	var d workflow.Definition
	if len(w.Definition) == 0 {
		return d, "", errors.New("definition is missing")
	}
	if err := workflow.Decode(w.Definition, &d); err != nil {
		return d, "", err
	}
	_, hash, err := workflow.DefinitionHash(d)
	return d, hash, err
}

// scheduleSelection reads a declared selection as strictly as drafting a
// schedule does.
func scheduleSelection(sc Schedule) (workflow.ScheduleSelection, error) {
	var x workflow.ScheduleSelection
	if len(sc.Selection) == 0 {
		return x, errors.New("selection is missing")
	}
	if err := workflow.Decode(sc.Selection, &x); err != nil {
		return x, err
	}
	return workflow.NormalizeScheduleSelection(x)
}

func digest(v any) string {
	raw, _ := json.Marshal(v)
	return secure.Digest(raw)
}

func depth(p string) int { return strings.Count(p, "/") }

// MakePlan compares the configuration with the partner's current state.
func MakePlan(ctx context.Context, s State, c *Config) (*Plan, error) {
	p := &Plan{Schema: Schema, ConfigSHA256: digest(c), Changes: []Change{}}
	add := func(ch Change) {
		if ch.Action != "unchanged" {
			p.Pending++
		}
		p.Changes = append(p.Changes, ch)
	}
	// Groups come first, so folders may name groups the file declares.
	// existing names the declared groups that are active now, whose own
	// unused-accounts rule is read later.
	usable, existing := map[string]bool{}, map[string]bool{}
	needGroups := len(c.AccountGroups) > 0
	for _, f := range c.Folders {
		if f.Group != nil && *f.Group != "" {
			needGroups = true
		}
	}
	for _, t := range c.AccountTemplates {
		if t.Group != "" {
			needGroups = true
		}
	}
	if needGroups {
		list, err := s.Groups(ctx)
		if err != nil {
			return nil, err
		}
		current := map[string]store.AccountGroup{}
		for _, g := range list {
			current[g.ID] = g
			if g.State == "active" {
				usable[g.ID] = true
			}
		}
		for _, g := range c.AccountGroups {
			cur, exists := current[g.ID]
			want := store.AccountGroupInput{Label: g.Label, Members: g.Members}
			switch {
			case !exists && g.Retired:
				return nil, problem("group %s: cannot retire a group that does not exist", g.ID)
			case !exists:
				add(Change{Resource: "account_group", Key: g.ID, Action: "create", To: want})
				usable[g.ID] = true
			case cur.State == "retired" && g.Retired:
				add(Change{Resource: "account_group", Key: g.ID, Action: "unchanged", ExpectedRevision: cur.Revision})
			case cur.State == "retired":
				return nil, problem("group %s is retired and stays retired; give the new group a new id", g.ID)
			case g.Retired:
				add(Change{Resource: "account_group", Key: g.ID, Action: "retire", ExpectedRevision: cur.Revision})
				delete(usable, g.ID)
			case cur.Label != g.Label || !slices.Equal(cur.Members, g.Members):
				add(Change{Resource: "account_group", Key: g.ID, Action: "update", ExpectedRevision: cur.Revision, From: store.AccountGroupInput{Label: cur.Label, Members: cur.Members}, To: want})
				existing[g.ID] = true
			default:
				add(Change{Resource: "account_group", Key: g.ID, Action: "unchanged", ExpectedRevision: cur.Revision})
				existing[g.ID] = true
			}
		}
	}
	folderTo := func(mode uint32, group *string) map[string]string {
		out := map[string]string{"mode": modeText(mode)}
		if group != nil {
			out["group_id"] = *group
		}
		return out
	}
	folders := slices.Clone(c.Folders)
	slices.SortStableFunc(folders, func(a, b Folder) int {
		if d := depth(a.Path) - depth(b.Path); d != 0 {
			return d
		}
		return strings.Compare(a.Path, b.Path)
	})
	planned := map[string]bool{}
	for _, f := range folders {
		want, _ := ParseMode(f.Mode)
		if f.Group != nil && *f.Group != "" && !usable[*f.Group] {
			return nil, problem("folder %s: group %s neither is active nor is declared active in the configuration", f.Path, *f.Group)
		}
		e, err := s.Stat(ctx, f.Path)
		switch {
		case errors.Is(err, store.ErrNotFound):
			parent := vpath.Parent(f.Path)
			if parent != "/" && !planned[parent] {
				pe, perr := s.Stat(ctx, parent)
				if perr != nil || pe.Kind != "dir" {
					return nil, problem("folder %s: its parent %s neither exists nor is in the configuration", f.Path, parent)
				}
			}
			add(Change{Resource: "folder", Key: f.Path, Action: "create", To: folderTo(want, f.Group)})
			planned[f.Path] = true
		case err != nil:
			return nil, err
		case e.Kind != "dir":
			return nil, problem("folder %s: a file is at that path", f.Path)
		case e.Mode != want || (f.Group != nil && *f.Group != e.Group):
			add(Change{Resource: "folder", Key: f.Path, Action: "update", ExpectedRevision: e.Revision, From: folderTo(e.Mode, &e.Group), To: folderTo(want, f.Group)})
		default:
			add(Change{Resource: "folder", Key: f.Path, Action: "unchanged", ExpectedRevision: e.Revision})
		}
	}
	if r := c.Retention; r != nil {
		cur, err := s.Retention(ctx)
		if err != nil {
			return nil, err
		}
		switch {
		case cur == nil:
			add(Change{Resource: "retention", Key: "partner", Action: "create", To: r})
		case cur.MinimumSeconds != r.MinimumSeconds || !sameOptional(cur.ExpireAfterSeconds, r.ExpireAfterSeconds) || !sameOptional(cur.ExpireRefusedAfterSeconds, r.ExpireRefusedAfterSeconds):
			add(Change{Resource: "retention", Key: "partner", Action: "update", ExpectedRevision: cur.Revision, From: Retention{cur.MinimumSeconds, cur.ExpireAfterSeconds, cur.ExpireRefusedAfterSeconds}, To: r})
		default:
			add(Change{Resource: "retention", Key: "partner", Action: "unchanged", ExpectedRevision: cur.Revision})
		}
	}
	if a := c.AccountInactivity; a != nil {
		cur, err := s.AccountInactivity(ctx)
		if err != nil {
			return nil, err
		}
		// A partner that never set the rule has it off at revision 0.
		same := (cur.InactiveDays == nil) == (a.InactiveDays == nil) && (a.InactiveDays == nil || *cur.InactiveDays == *a.InactiveDays)
		switch {
		case same:
			add(Change{Resource: "account_inactivity", Key: "partner", Action: "unchanged", ExpectedRevision: cur.Revision})
		case cur.Revision == 0:
			add(Change{Resource: "account_inactivity", Key: "partner", Action: "create", To: a})
		default:
			add(Change{Resource: "account_inactivity", Key: "partner", Action: "update", ExpectedRevision: cur.Revision, From: AccountInactivity{cur.InactiveDays}, To: a})
		}
	}
	if l := c.LinkGrace; l != nil {
		cur, err := s.LinkGrace(ctx)
		if err != nil {
			return nil, err
		}
		switch {
		case (cur.GraceDays == nil) == (l.GraceDays == nil) && (l.GraceDays == nil || *cur.GraceDays == *l.GraceDays):
			add(Change{Resource: "link_grace", Key: "partner", Action: "unchanged", ExpectedRevision: cur.Revision})
		case cur.Revision == 0:
			add(Change{Resource: "link_grace", Key: "partner", Action: "create", To: l})
		default:
			add(Change{Resource: "link_grace", Key: "partner", Action: "update", ExpectedRevision: cur.Revision, From: LinkGrace{cur.GraceDays}, To: l})
		}
	}
	// Each group's own rule comes after the groups, so a group the file
	// creates exists before its rule is set. A group made by this plan has
	// no rule yet (off, revision 0).
	for _, g := range c.AccountGroups {
		a := g.AccountInactivity
		if a == nil || g.Retired {
			continue
		}
		cur := &store.AccountGroupInactivity{GroupID: g.ID}
		if existing[g.ID] {
			var err error
			if cur, err = s.GroupInactivity(ctx, g.ID); err != nil {
				return nil, err
			}
		}
		same := (cur.InactiveDays == nil) == (a.InactiveDays == nil) && (a.InactiveDays == nil || *cur.InactiveDays == *a.InactiveDays)
		switch {
		case same:
			add(Change{Resource: "account_group_inactivity", Key: g.ID, Action: "unchanged", ExpectedRevision: cur.Revision})
		case cur.Revision == 0:
			add(Change{Resource: "account_group_inactivity", Key: g.ID, Action: "create", To: a})
		default:
			add(Change{Resource: "account_group_inactivity", Key: g.ID, Action: "update", ExpectedRevision: cur.Revision, From: AccountInactivity{cur.InactiveDays}, To: a})
		}
	}
	if b := c.Branding; b != nil {
		cur, err := s.Branding(ctx)
		if err != nil && !errors.Is(err, store.ErrBrandingNotSet) {
			return nil, err
		}
		switch {
		case cur == nil:
			add(Change{Resource: "branding", Key: "partner", Action: "create", To: b})
		case cur.DisplayName != b.DisplayName || cur.Accent != b.Accent || cur.Message != b.Message:
			add(Change{Resource: "branding", Key: "partner", Action: "update", ExpectedRevision: cur.Revision, From: Branding{cur.DisplayName, cur.Accent, cur.Message}, To: b})
		default:
			add(Change{Resource: "branding", Key: "partner", Action: "unchanged", ExpectedRevision: cur.Revision})
		}
	}
	if len(c.AccountTemplates) > 0 {
		list, err := s.Templates(ctx)
		if err != nil {
			return nil, err
		}
		current := map[string]store.AccountTemplate{}
		for _, t := range list {
			current[t.ID] = t
		}
		for _, t := range c.AccountTemplates {
			cur, exists := current[t.ID]
			want := store.AccountTemplateInput{Label: t.Label, Root: t.Root, HomeFolders: t.HomeFolders, Permissions: t.Permissions, LifetimeDays: t.LifetimeDays, Group: t.Group}
			if t.Group != "" && !usable[t.Group] {
				return nil, problem("template %s: group %s neither is active nor is declared active in the configuration", t.ID, t.Group)
			}
			switch {
			case !exists && t.Retired:
				return nil, problem("template %s: cannot retire a template that does not exist", t.ID)
			case !exists:
				add(Change{Resource: "account_template", Key: t.ID, Action: "create", To: want})
			case cur.State == "retired" && t.Retired:
				add(Change{Resource: "account_template", Key: t.ID, Action: "unchanged", ExpectedRevision: cur.Revision})
			case cur.State == "retired":
				return nil, problem("template %s is retired and stays retired; give the new template a new id", t.ID)
			case t.Retired:
				add(Change{Resource: "account_template", Key: t.ID, Action: "retire", ExpectedRevision: cur.Revision})
			case cur.Label != t.Label || cur.Root != t.Root || cur.HomeFolders != t.HomeFolders || !slices.Equal(cur.Permissions, t.Permissions) || !sameOptional(cur.LifetimeDays, t.LifetimeDays) || cur.Group != t.Group:
				from := store.AccountTemplateInput{Label: cur.Label, Root: cur.Root, HomeFolders: cur.HomeFolders, Permissions: cur.Permissions, LifetimeDays: cur.LifetimeDays, Group: cur.Group}
				add(Change{Resource: "account_template", Key: t.ID, Action: "update", ExpectedRevision: cur.Revision, From: from, To: want})
			default:
				add(Change{Resource: "account_template", Key: t.ID, Action: "unchanged", ExpectedRevision: cur.Revision})
			}
		}
	}
	// Workflows last: each is compared with its newest version by hash. A
	// different definition is a draft (a new version that still needs an
	// ordinary approval); "from" says which version, hash and state it
	// found, so an approval or a new version in between changes the plan.
	for _, w := range c.Workflows {
		_, hash, err := workflowDefinition(w)
		if err != nil {
			return nil, problem("workflow %s: not a valid workflow definition: %v", w.ID, err)
		}
		cur, err := s.Workflow(ctx, w.ID)
		if errors.Is(err, store.ErrNotFound) {
			return nil, problem("workflow %s does not exist: create it once with workflow-draft, then keep its definition here", w.ID)
		}
		if err != nil {
			return nil, err
		}
		ch := Change{Resource: "workflow", Key: w.ID, Action: "unchanged", ExpectedRevision: int64(cur.Version),
			From: map[string]any{"version": cur.Version, "definition_hash": cur.Hash, "state": cur.State}}
		if cur.Hash != hash {
			ch.Action, ch.To = "draft", map[string]string{"definition_hash": hash}
		}
		add(ch)
	}
	// Schedules after workflows: each selection is previewed as drafting
	// would (so it must name an approved workflow version and an existing
	// folder) and its hash compared with the newest version's.
	for _, sc := range c.Schedules {
		x, err := scheduleSelection(sc)
		if err != nil {
			return nil, problem("schedule %s: not a valid schedule selection: %v", sc.ID, err)
		}
		cur, err := s.Schedule(ctx, sc.ID)
		if errors.Is(err, store.ErrNotFound) {
			return nil, problem("schedule %s does not exist: create it once with workflow-schedule-draft, then keep its selection here", sc.ID)
		}
		if err != nil {
			return nil, err
		}
		preview, err := s.PreviewSchedule(ctx, x)
		if errors.Is(err, store.ErrForbidden) {
			return nil, err
		}
		if err != nil {
			return nil, problem("schedule %s: this selection cannot be drafted now: %v", sc.ID, err)
		}
		ch := Change{Resource: "schedule", Key: sc.ID, Action: "unchanged", ExpectedRevision: int64(cur.Version),
			From: map[string]any{"version": cur.Version, "definition_hash": cur.Hash, "state": cur.State}}
		if cur.Hash != preview.Hash {
			ch.Action, ch.To = "draft", map[string]string{"definition_hash": preview.Hash}
		}
		add(ch)
	}
	p.PlanSHA256 = digest(struct {
		Config  string   `json:"config_sha256"`
		Changes []Change `json:"changes"`
	}{p.ConfigSHA256, p.Changes})
	return p, nil
}

func sameOptional[T comparable](a, b *T) bool {
	return (a == nil && b == nil) || (a != nil && b != nil && *a == *b)
}

// Apply makes the plan the operator reviewed (named by its digest). It
// plans again first and refuses if the digest differs, so nothing is made
// from a stale review; each change also sends its expected revision, so a
// race after that check is refused by the service itself. Request keys
// come from the plan digest, so retrying the same reviewed plan after a
// lost answer replays instead of repeating.
func Apply(ctx context.Context, s State, e Effects, c *Config, reviewed string) (*Report, error) {
	p, err := MakePlan(ctx, s, c)
	if err != nil {
		return nil, err
	}
	if p.PlanSHA256 != reviewed {
		return nil, ErrPlanChanged
	}
	r := &Report{PlanSHA256: p.PlanSHA256, Outcomes: []Outcome{}}
	for i, ch := range p.Changes {
		if ch.Action == "unchanged" {
			continue
		}
		key := fmt.Sprintf("config-%s-%03d", p.PlanSHA256[:24], i)
		o := Outcome{Index: i, Resource: ch.Resource, Key: ch.Key, Action: ch.Action, Result: "applied"}
		var err error
		switch ch.Resource {
		case "folder":
			to := ch.To.(map[string]string)
			want, _ := ParseMode(to["mode"])
			group, named := to["group_id"]
			cmd := store.PathCommand{Operation: "mkdir", Path: ch.Key, Mode: &want}
			if ch.Action == "update" {
				rev := ch.ExpectedRevision
				cmd = store.PathCommand{Operation: "setstat", Path: ch.Key, Mode: &want, ExpectedRevision: &rev}
				if named {
					cmd.Group = &group
				}
			}
			var res *store.PathResult
			if res, err = e.PathCommand(ctx, key, cmd); err == nil {
				o.Revision = res.Entry.Revision
				if res.Replayed {
					o.Result = "replayed"
				}
				// A new folder takes its parent's group; naming another one
				// is a second, revision-bound change of the folder just made.
				if ch.Action == "create" && named && res.Entry.Group != group {
					rev := res.Entry.Revision
					if res, err = e.PathCommand(ctx, key+"-group", store.PathCommand{Operation: "setstat", Path: ch.Key, Mode: &want, Group: &group, ExpectedRevision: &rev}); err == nil {
						o.Revision = res.Entry.Revision
					}
				}
			}
		case "account_group":
			cmd := store.AccountGroupCommand{Operation: ch.Action, ID: ch.Key, ExpectedRevision: ch.ExpectedRevision}
			if ch.Action != "retire" {
				in := ch.To.(store.AccountGroupInput)
				cmd.Group = &in
			}
			var res *store.AccountGroupResult
			if res, err = e.ChangeGroup(ctx, cmd); err == nil {
				o.Revision = res.Group.Revision
				if res.Replayed {
					o.Result = "replayed"
				}
			}
		case "retention":
			want := c.Retention
			var res *store.RetentionResult
			if res, err = e.SetRetention(ctx, key, store.RetentionPolicyCommand{ExpectedRevision: ch.ExpectedRevision, MinimumSeconds: want.MinimumSeconds, ExpireAfterSeconds: want.ExpireAfterSeconds, ExpireRefusedAfterSeconds: want.ExpireRefusedAfterSeconds}); err == nil {
				o.Revision = res.Policy.Revision
				if res.Replayed {
					o.Result = "replayed"
				}
			}
		case "account_inactivity":
			var res *store.AccountInactivityResult
			if res, err = e.SetAccountInactivity(ctx, store.AccountInactivityCommand{InactiveDays: c.AccountInactivity.InactiveDays, ExpectedRevision: ch.ExpectedRevision}); err == nil {
				o.Revision = res.Rule.Revision
				if res.Replayed {
					o.Result = "replayed"
				}
			}
		case "link_grace":
			var res *store.LinkGraceResult
			if res, err = e.SetLinkGrace(ctx, store.LinkGraceCommand{GraceDays: c.LinkGrace.GraceDays, ExpectedRevision: ch.ExpectedRevision}); err == nil {
				o.Revision = res.Rule.Revision
				if res.Replayed {
					o.Result = "replayed"
				}
			}
		case "account_group_inactivity":
			var want *AccountInactivity
			for _, g := range c.AccountGroups {
				if g.ID == ch.Key {
					want = g.AccountInactivity
				}
			}
			if want == nil {
				err = ErrConfig
				break
			}
			var res *store.AccountGroupInactivityResult
			if res, err = e.SetGroupInactivity(ctx, ch.Key, store.AccountInactivityCommand{InactiveDays: want.InactiveDays, ExpectedRevision: ch.ExpectedRevision}); err == nil {
				o.Revision = res.Rule.Revision
				if res.Replayed {
					o.Result = "replayed"
				}
			}
		case "branding":
			want := c.Branding
			var res *store.Branding
			if res, err = e.SetBranding(ctx, store.BrandingInput{ExpectedRevision: ch.ExpectedRevision, DisplayName: want.DisplayName, Accent: want.Accent, Message: want.Message, KeepLogo: true}); err == nil {
				o.Revision = res.Revision
			}
		case "account_template":
			cmd := store.AccountTemplateCommand{Operation: ch.Action, ID: ch.Key, ExpectedRevision: ch.ExpectedRevision}
			if ch.Action != "retire" {
				in := ch.To.(store.AccountTemplateInput)
				cmd.Template = &in
			}
			var res *store.AccountTemplateResult
			if res, err = e.ChangeTemplate(ctx, cmd); err == nil {
				o.Revision = res.Template.Revision
				if res.Replayed {
					o.Result = "replayed"
				}
			}
		case "workflow":
			// The new version holds the declared definition, after exactly
			// the version the plan found; it is a draft until approved.
			var d workflow.Definition
			for _, w := range c.Workflows {
				if w.ID == ch.Key {
					d, _, err = workflowDefinition(w)
				}
			}
			var res *workflow.Result
			if err == nil {
				res, err = e.DraftWorkflow(ctx, key, workflow.DraftRequest{ID: ch.Key, ExpectedVersion: int(ch.ExpectedRevision), Definition: d})
			}
			if err == nil {
				var made store.Configuration
				if err = json.Unmarshal(res.Resource, &made); err == nil {
					o.Revision = int64(made.Version)
				}
				if res.Replayed {
					o.Result = "replayed"
				}
			}
		case "schedule":
			// The new version holds the declared selection, drafted with the
			// hash the plan previewed, after the version the plan found.
			var x workflow.ScheduleSelection
			for _, sc := range c.Schedules {
				if sc.ID == ch.Key {
					x, err = scheduleSelection(sc)
				}
			}
			to, _ := ch.To.(map[string]string)
			var res *workflow.Result
			if err == nil {
				res, err = e.DraftSchedule(ctx, key, workflow.ScheduleDraftRequest{ID: ch.Key, ExpectedVersion: int(ch.ExpectedRevision), Selection: x, Hash: to["definition_hash"]})
			}
			if err == nil {
				var made workflow.ScheduleResource
				if err = json.Unmarshal(res.Resource, &made); err == nil {
					o.Revision = int64(made.Schedule.Version)
				}
				if res.Replayed {
					o.Result = "replayed"
				}
			}
		default:
			err = ErrConfig
		}
		if err != nil {
			r.Stopped = fmt.Sprintf("change %d (%s %s %s): %v", i, ch.Action, ch.Resource, ch.Key, err)
			return r, err
		}
		r.Outcomes = append(r.Outcomes, o)
	}
	return r, nil
}

package store

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// Account groups: named sets of a partner's accounts that a folder can name
// (migration 153). A folder naming a group gives its group mode bits only to
// the group's members; every other account gets its other bits. Account
// managers keep groups; changing members takes effect at each member's next
// action, because every transaction reads its actor's groups afresh.

var (
	ErrGroupInput    = errors.New("invalid account group")
	ErrGroupNotFound = errors.New("account group not found")
	ErrGroupRetired  = errors.New("account group is retired")
)

const (
	GroupMaxMembers = 1000
	groupListLimit  = 200
)

type AccountGroupInput struct {
	Label   string   `json:"label"`
	Members []string `json:"members"`
}

// AccountGroupCommand creates a group (with a caller-chosen ID, so a retry
// returns the same group), updates its label and members, or retires it,
// each naming the revision it replaces (0 to create).
type AccountGroupCommand struct {
	Operation        string             `json:"operation"`
	ID               string             `json:"id"`
	ExpectedRevision int64              `json:"expected_revision"`
	Group            *AccountGroupInput `json:"group,omitempty"`
}

type AccountGroup struct {
	ID        string    `json:"id"`
	Label     string    `json:"label"`
	Members   []string  `json:"members"`
	State     string    `json:"state"`
	Revision  int64     `json:"revision"`
	ChangedBy string    `json:"changed_by"`
	ChangedAt time.Time `json:"changed_at"`
}

type AccountGroupResult struct {
	Group    AccountGroup `json:"group"`
	Replayed bool         `json:"replayed"`
}

// NormalizeGroupInput checks a group the way saving it would and returns it
// with its members lower-cased, sorted and distinct.
func NormalizeGroupInput(in AccountGroupInput) (AccountGroupInput, error) {
	if !validGuestLabel(in.Label) || !validFormText(in.Label, 64, false) || len(in.Members) > GroupMaxMembers {
		return in, ErrGroupInput
	}
	members := make([]string, 0, len(in.Members))
	for _, m := range in.Members {
		m = strings.ToLower(m)
		if !ValidID(m) {
			return in, ErrGroupInput
		}
		members = append(members, m)
	}
	slices.Sort(members)
	if len(slices.Compact(slices.Clone(members))) != len(members) {
		return in, ErrGroupInput
	}
	in.Members = members
	return in, nil
}

const groupColumns = `g.group_id::text,g.label,g.members::text[],g.state,g.revision,g.changed_by::text,e.happened_at
 FROM account_groups g JOIN events e ON (e.tenant_id,e.partner_id,e.event_id)=(g.tenant_id,g.partner_id,g.changed_event_id)`

func scanGroup(row pgx.Row) (*AccountGroup, error) {
	var g AccountGroup
	err := row.Scan(&g.ID, &g.Label, &g.Members, &g.State, &g.Revision, &g.ChangedBy, &g.ChangedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrGroupNotFound
	}
	if err != nil {
		return nil, err
	}
	g.ChangedAt = g.ChangedAt.UTC()
	if g.Members == nil {
		g.Members = []string{}
	}
	return &g, nil
}

func groupPayload(g AccountGroup) map[string]any {
	return map[string]any{"group_id": g.ID, "label": g.Label, "members": g.Members, "state": g.State, "revision": g.Revision}
}

// AccountGroups lists the partner's groups, active first (account managers).
func (s *Store) AccountGroups(ctx context.Context, scope Scope) ([]AccountGroup, error) {
	t, err := s.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	if err = t.requireAccountManager(); err != nil {
		return nil, err
	}
	rows, err := t.Tx.Query(ctx, `SELECT `+groupColumns+` ORDER BY (g.state='active') DESC,lower(g.label),g.group_id LIMIT $1`, groupListLimit)
	if err != nil {
		return nil, err
	}
	out := []AccountGroup{}
	for rows.Next() {
		g, err := scanGroup(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		out = append(out, *g)
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		return nil, err
	}
	return out, t.Tx.Commit(ctx)
}

// ChangeAccountGroup creates, updates or retires a group as an account
// manager. Members must be accounts of the partner; an active label is
// unique; a retired group stays retired and its folders then give their
// group bits to nobody.
func (s *Store) ChangeAccountGroup(ctx context.Context, scope Scope, c AccountGroupCommand) (*AccountGroupResult, error) {
	if !ValidID(c.ID) {
		return nil, ErrGroupInput
	}
	c.ID = strings.ToLower(c.ID)
	var in AccountGroupInput
	switch c.Operation {
	case "create", "update":
		if c.Group == nil || (c.Operation == "create") != (c.ExpectedRevision == 0) {
			return nil, ErrGroupInput
		}
		var err error
		if in, err = NormalizeGroupInput(*c.Group); err != nil {
			return nil, err
		}
	case "retire":
		if c.Group != nil || c.ExpectedRevision < 1 {
			return nil, ErrGroupInput
		}
	default:
		return nil, ErrGroupInput
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	t, err := s.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	if err = t.requireAccountManager(); err != nil {
		return nil, err
	}
	if c.Operation != "retire" && len(in.Members) > 0 {
		var known int
		if err = t.Tx.QueryRow(ctx, `SELECT count(*) FROM credentials WHERE actor_id=ANY($1::uuid[])`, in.Members).Scan(&known); err != nil {
			return nil, err
		}
		if known != len(in.Members) {
			return nil, ErrGroupInput
		}
	}
	current, err := scanGroup(t.Tx.QueryRow(ctx, `SELECT `+groupColumns+` WHERE g.group_id=$1 FOR UPDATE OF g`, c.ID))
	if err != nil && !errors.Is(err, ErrGroupNotFound) {
		return nil, err
	}
	var next AccountGroup
	switch c.Operation {
	case "create":
		if current != nil {
			if current.Revision == 1 && current.State == "active" && current.Label == in.Label && slices.Equal(current.Members, in.Members) {
				return &AccountGroupResult{Group: *current, Replayed: true}, t.Tx.Commit(ctx)
			}
			return nil, ErrConflict
		}
		next = AccountGroup{ID: c.ID, State: "active", Revision: 1}
	default:
		if current == nil {
			return nil, ErrGroupNotFound
		}
		if current.State != "active" {
			return nil, ErrGroupRetired
		}
		if current.Revision != c.ExpectedRevision {
			return nil, ErrRevision
		}
		next = *current
		next.Revision++
		if c.Operation == "retire" {
			next.State = "retired"
		}
	}
	if c.Operation != "retire" {
		var taken bool
		if err = t.Tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM account_groups WHERE state='active' AND lower(label)=lower($1) AND group_id<>$2)`, in.Label, c.ID).Scan(&taken); err != nil {
			return nil, err
		}
		if taken {
			return nil, ErrExists
		}
		next.Label, next.Members = in.Label, in.Members
	}
	event, err := t.Append(ctx, "AccountGroupChanged", next.ID, groupPayload(next))
	if err != nil {
		return nil, err
	}
	if c.Operation == "create" {
		_, err = t.Tx.Exec(ctx, `INSERT INTO account_groups(tenant_id,partner_id,group_id,label,members,state,revision,changed_by,changed_event_id) VALUES($1,$2,$3,$4,$5::uuid[],'active',1,$6,$7)`,
			t.Scope.Tenant, t.Scope.Partner, next.ID, next.Label, next.Members, t.Actor, event)
	} else {
		_, err = t.Tx.Exec(ctx, `UPDATE account_groups SET label=$2,members=$3::uuid[],state=$4,revision=$5,changed_by=$6,changed_event_id=$7 WHERE group_id=$1`,
			next.ID, next.Label, next.Members, next.State, next.Revision, t.Actor, event)
	}
	if err != nil {
		return nil, err
	}
	saved, err := scanGroup(t.Tx.QueryRow(ctx, `SELECT `+groupColumns+` WHERE g.group_id=$1`, next.ID))
	if err != nil {
		return nil, err
	}
	return &AccountGroupResult{Group: *saved}, t.Tx.Commit(ctx)
}

// joinGroup adds an account to an active group as the next group revision.
// Its caller must be an account manager (row security and the group guard
// both check).
func (t *Transaction) joinGroup(ctx context.Context, group, account string) error {
	g, err := scanGroup(t.Tx.QueryRow(ctx, `SELECT `+groupColumns+` WHERE g.group_id=$1 FOR UPDATE OF g`, group))
	if err != nil {
		return err
	}
	if g.State != "active" {
		return ErrGroupRetired
	}
	if slices.Contains(g.Members, account) {
		return nil
	}
	if len(g.Members) >= GroupMaxMembers {
		return ErrGroupInput
	}
	g.Members = append(g.Members, account)
	slices.Sort(g.Members)
	g.Revision++
	event, err := t.Append(ctx, "AccountGroupChanged", g.ID, groupPayload(*g))
	if err != nil {
		return err
	}
	_, err = t.Tx.Exec(ctx, `UPDATE account_groups SET members=$2::uuid[],revision=$3,changed_by=$4,changed_event_id=$5 WHERE group_id=$1`, g.ID, g.Members, g.Revision, t.Actor, event)
	return err
}

// AccountGroupForExport reads one active group at exactly the revision an
// export lists, for an account manager: its label and its members as this
// workspace's account IDs. A group changed or retired since the listing is
// refused, so an export never mixes two revisions of one group.
func (t *Transaction) AccountGroupForExport(ctx context.Context, id string, revision int64) (*AccountGroup, error) {
	if !ValidID(id) || revision < 1 {
		return nil, ErrGroupInput
	}
	if err := t.requireAccountManager(); err != nil {
		return nil, err
	}
	g, err := scanGroup(t.Tx.QueryRow(ctx, `SELECT `+groupColumns+` WHERE g.group_id=$1`, strings.ToLower(id)))
	if err != nil {
		return nil, err
	}
	if g.State != "active" {
		return nil, ErrGroupRetired
	}
	if g.Revision != revision {
		return nil, ErrRevision
	}
	return g, nil
}

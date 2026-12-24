package store

import (
	"context"
	"encoding/json"
	"errors"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/vpath"
	"github.com/jackc/pgx/v5"
	"golang.org/x/text/unicode/norm"
)

// Account templates (152_account_templates.sql): an account manager's
// approved shapes for new accounts. A template names the folder an account
// opens (or, with home folders, a folder of its own made inside it for each
// new account), what it may do there and how long it lasts. Creating an
// account from a template is the ordinary account creation, in the same
// transaction as its home folder, re-checked by every account guard.

var (
	ErrTemplateInput    = errors.New("invalid account template")
	ErrTemplateNotFound = errors.New("no account template matches")
	ErrTemplateRetired  = errors.New("this account template is retired")
)

const (
	TemplateMaxLifetimeDays = 3650
	templateListLimit       = 200
)

type AccountTemplateInput struct {
	Label        string   `json:"label"`
	Root         string   `json:"namespace_root"`
	HomeFolders  bool     `json:"home_folders"`
	Permissions  []string `json:"permissions"`
	LifetimeDays *int     `json:"lifetime_days"`
	// Group, when set, is the account group every account made from the
	// template joins.
	Group string `json:"group_id,omitempty"`
}

// AccountTemplateCommand creates (with a caller-chosen ID, so a retry
// returns the same template), updates or retires one template. Update and
// retire name the revision they replace.
type AccountTemplateCommand struct {
	Operation        string                `json:"operation"`
	ID               string                `json:"id"`
	ExpectedRevision int64                 `json:"expected_revision"`
	Template         *AccountTemplateInput `json:"template,omitempty"`
}

type AccountTemplate struct {
	ID           string    `json:"id"`
	Label        string    `json:"label"`
	Root         string    `json:"namespace_root"`
	HomeFolders  bool      `json:"home_folders"`
	Permissions  []string  `json:"permissions"`
	LifetimeDays *int      `json:"lifetime_days"`
	Group        string    `json:"group_id,omitempty"`
	State        string    `json:"state"`
	Revision     int64     `json:"revision"`
	ChangedBy    string    `json:"changed_by"`
	ChangedAt    time.Time `json:"changed_at"`
}

type AccountTemplateResult struct {
	Template AccountTemplate `json:"template"`
	Replayed bool            `json:"replayed"`
}

// TemplateAccountInput makes one account from the reviewed revision of a
// template. The caller makes the credential and sends only its digest.
type TemplateAccountInput struct {
	TemplateID       string `json:"template_id"`
	TemplateRevision int64  `json:"template_revision"`
	ID               string `json:"id"`
	Label            string `json:"label"`
	CredentialHash   string `json:"credential_sha256"`
}

// NormalizeTemplateInput checks a template the way saving it would and
// returns it with its permissions sorted, so a plan can refuse it early.
func NormalizeTemplateInput(in AccountTemplateInput) (AccountTemplateInput, error) {
	return normalizeTemplate(in)
}

func normalizeTemplate(in AccountTemplateInput) (AccountTemplateInput, error) {
	root, err := vpath.Canonical(in.Root)
	if err != nil || root != in.Root || vpath.ControlPath(root) || len(root) > 768 || !validGuestLabel(in.Label) || !validFormText(in.Label, 64, false) ||
		len(in.Permissions) < 1 || len(in.Permissions) > len(DefaultPermissions) ||
		(in.LifetimeDays != nil && (*in.LifetimeDays < 1 || *in.LifetimeDays > TemplateMaxLifetimeDays)) {
		return in, ErrTemplateInput
	}
	in.Group = strings.ToLower(in.Group)
	if in.Group != "" && !ValidID(in.Group) {
		return in, ErrTemplateInput
	}
	perms := slices.Clone(in.Permissions)
	slices.Sort(perms)
	for i, p := range perms {
		if !slices.Contains(DefaultPermissions, p) || (i > 0 && perms[i-1] == p) {
			return in, ErrTemplateInput
		}
	}
	in.Permissions = perms
	return in, nil
}

// HomeFolderName turns an account label into the folder name a home-folder
// template gives it: lower-case letters, digits and single dashes, at most 64
// characters, so "Acme Logistics (EU)" becomes "acme-logistics-eu".
func HomeFolderName(label string) (string, bool) {
	var b strings.Builder
	dash := false
	for _, r := range norm.NFKD.String(strings.ToLower(label)) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
			dash = false
		case unicode.Is(unicode.Mn, r):
		default:
			if !dash && b.Len() > 0 {
				b.WriteByte('-')
				dash = true
			}
		}
	}
	name := strings.TrimSuffix(b.String(), "-")
	if len(name) > 64 {
		name = strings.TrimSuffix(name[:64], "-")
	}
	if name == "freightctl" {
		name = ""
	}
	return name, name != ""
}

const templateColumns = `t.template_id::text,t.label,t.namespace_root,t.home_folders,t.permissions,t.lifetime_days,t.state,t.revision,t.changed_by::text,e.happened_at,coalesce(t.group_id::text,'')
 FROM account_templates t JOIN events e ON (e.tenant_id,e.partner_id,e.event_id)=(t.tenant_id,t.partner_id,t.changed_event_id)`

func scanTemplate(row pgx.Row) (*AccountTemplate, error) {
	var a AccountTemplate
	err := row.Scan(&a.ID, &a.Label, &a.Root, &a.HomeFolders, &a.Permissions, &a.LifetimeDays, &a.State, &a.Revision, &a.ChangedBy, &a.ChangedAt, &a.Group)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrTemplateNotFound
	}
	if err != nil {
		return nil, err
	}
	a.ChangedAt = a.ChangedAt.UTC()
	return &a, nil
}

func templatePayload(a AccountTemplate) map[string]any {
	return map[string]any{"template_id": a.ID, "label": a.Label, "namespace_root": a.Root, "home_folders": a.HomeFolders, "permissions": a.Permissions,
		"lifetime_days": a.LifetimeDays, "state": a.State, "revision": a.Revision, "group_id": a.Group}
}

func sameTemplate(a AccountTemplate, in AccountTemplateInput) bool {
	return a.Label == in.Label && a.Root == in.Root && a.HomeFolders == in.HomeFolders && slices.Equal(a.Permissions, in.Permissions) && a.Group == in.Group &&
		(a.LifetimeDays == nil) == (in.LifetimeDays == nil) && (a.LifetimeDays == nil || *a.LifetimeDays == *in.LifetimeDays)
}

// AccountTemplates lists the partner's templates for an account manager,
// active ones first.
func (s *Store) AccountTemplates(ctx context.Context, scope Scope) ([]AccountTemplate, error) {
	t, err := s.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	if err = t.requireAccountManager(); err != nil {
		return nil, err
	}
	rows, err := t.Tx.Query(ctx, `SELECT `+templateColumns+` ORDER BY (t.state='active') DESC,lower(t.label),t.template_id LIMIT $1`, templateListLimit)
	if err != nil {
		return nil, err
	}
	out := []AccountTemplate{}
	for rows.Next() {
		a, err := scanTemplate(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		out = append(out, *a)
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		return nil, err
	}
	return out, t.Tx.Commit(ctx)
}

// ChangeAccountTemplate creates, updates or retires one template.
func (s *Store) ChangeAccountTemplate(ctx context.Context, scope Scope, c AccountTemplateCommand) (*AccountTemplateResult, error) {
	if !ValidID(c.ID) {
		return nil, ErrTemplateInput
	}
	c.ID = strings.ToLower(c.ID)
	var in AccountTemplateInput
	switch c.Operation {
	case "create", "update":
		if c.Template == nil || (c.Operation == "create") != (c.ExpectedRevision == 0) {
			return nil, ErrTemplateInput
		}
		var err error
		if in, err = normalizeTemplate(*c.Template); err != nil {
			return nil, err
		}
	case "retire":
		if c.Template != nil || c.ExpectedRevision < 1 {
			return nil, ErrTemplateInput
		}
	default:
		return nil, ErrTemplateInput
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
	current, err := scanTemplate(t.Tx.QueryRow(ctx, `SELECT `+templateColumns+` WHERE t.template_id=$1 FOR UPDATE OF t`, c.ID))
	if err != nil && !errors.Is(err, ErrTemplateNotFound) {
		return nil, err
	}
	var next AccountTemplate
	switch c.Operation {
	case "create":
		if current != nil {
			if current.Revision == 1 && current.State == "active" && sameTemplate(*current, in) {
				return &AccountTemplateResult{Template: *current, Replayed: true}, t.Tx.Commit(ctx)
			}
			return nil, ErrConflict
		}
		var taken bool
		if err = t.Tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM account_templates WHERE state='active' AND lower(label)=lower($1))`, in.Label).Scan(&taken); err != nil {
			return nil, err
		}
		if taken {
			return nil, ErrExists
		}
		next = AccountTemplate{ID: c.ID, State: "active", Revision: 1}
	default:
		if current == nil {
			return nil, ErrTemplateNotFound
		}
		if current.State != "active" {
			return nil, ErrTemplateRetired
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
		next.Label, next.Root, next.HomeFolders, next.Permissions, next.LifetimeDays, next.Group = in.Label, in.Root, in.HomeFolders, in.Permissions, in.LifetimeDays, in.Group
		if next.Group != "" {
			var active bool
			if err = t.Tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM account_groups WHERE group_id=$1 AND state='active')`, next.Group).Scan(&active); err != nil {
				return nil, err
			}
			if !active {
				return nil, ErrGroupNotFound
			}
		}
	}
	event, err := t.Append(ctx, "AccountTemplateChanged", next.ID, templatePayload(next))
	if err != nil {
		return nil, err
	}
	if c.Operation == "create" {
		_, err = t.Tx.Exec(ctx, `INSERT INTO account_templates(tenant_id,partner_id,template_id,label,namespace_root,home_folders,permissions,lifetime_days,state,revision,changed_by,changed_event_id,group_id)
			VALUES($1,$2,$3,$4,$5,$6,$7,$8,'active',1,$9,$10,nullif($11,'')::uuid)`, t.Scope.Tenant, t.Scope.Partner, next.ID, next.Label, next.Root, next.HomeFolders, next.Permissions, next.LifetimeDays, t.Actor, event, next.Group)
	} else {
		_, err = t.Tx.Exec(ctx, `UPDATE account_templates SET label=$2,namespace_root=$3,home_folders=$4,permissions=$5,lifetime_days=$6,state=$7,revision=$8,changed_by=$9,changed_event_id=$10,group_id=nullif($11,'')::uuid WHERE template_id=$1`,
			next.ID, next.Label, next.Root, next.HomeFolders, next.Permissions, next.LifetimeDays, next.State, next.Revision, t.Actor, event, next.Group)
	}
	if err != nil {
		return nil, err
	}
	saved, err := scanTemplate(t.Tx.QueryRow(ctx, `SELECT `+templateColumns+` WHERE t.template_id=$1`, next.ID))
	if err != nil {
		return nil, err
	}
	return &AccountTemplateResult{Template: *saved}, t.Tx.Commit(ctx)
}

// TemplateAccountResult is the account made, the template revision it was
// made from, and the home folder made for it, if any.
type TemplateAccountResult struct {
	AccountResult
	TemplateID       string `json:"template_id"`
	TemplateRevision int64  `json:"template_revision"`
	HomeFolder       string `json:"home_folder,omitempty"`
	Group            string `json:"group_id,omitempty"`
}

// CreateAccountFromTemplate makes one account from the reviewed revision of
// an active template, with its home folder in the same transaction. A
// retried key returns the original result before anything is recomputed,
// since a lifetime counts from the moment the account was made.
func (s *Store) CreateAccountFromTemplate(ctx context.Context, scope Scope, key string, in TemplateAccountInput, maxEntries int) (*TemplateAccountResult, error) {
	if !ValidBrowserOperationKey(key) || !ValidID(in.TemplateID) || in.TemplateRevision < 1 || !ValidID(in.ID) || !browserSecretHash.MatchString(in.CredentialHash) || !validGuestLabel(in.Label) {
		return nil, ErrTemplateInput
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	t, err := s.beginAuthenticated(ctx, scope, pgx.TxOptions{}, accountsAlone)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	if err = t.requireAccountManager(); err != nil {
		return nil, err
	}
	// The request's meaning: the same key with another template, revision,
	// account or label is a different request. The credential is not part
	// of it: re-running an import makes each person a new credential under
	// the same key, and must learn which accounts an earlier run made; the
	// account keeps its first credential, and the imports check by signing
	// in with the new file (docs/account-templates.md).
	meaning := secure.Digest([]byte("freightctl-template-account-v1\x00" + strings.ToLower(in.TemplateID) + "\x00" + strconv.FormatInt(in.TemplateRevision, 10) +
		"\x00" + strings.ToLower(in.ID) + "\x00" + in.Label))
	var receipt []byte
	err = t.Tx.QueryRow(ctx, `SELECT result FROM account_commands WHERE actor_id=$1 AND request_key=$2`, t.Actor, key).Scan(&receipt)
	if err == nil {
		// A replay answers what the first request made, from its template
		// receipt (migration 171). A key with no template receipt was used
		// for another account command, so this request conflicts with it.
		var prior TemplateAccountResult
		var priorMeaning string
		if json.Unmarshal(receipt, &prior.AccountResult) != nil {
			return nil, ErrConflict
		}
		err = t.Tx.QueryRow(ctx, `SELECT request_hash,template_id::text,template_revision,coalesce(home_folder,''),coalesce(group_id::text,'')
			FROM template_account_receipts WHERE actor_id=$1 AND request_key=$2`, t.Actor, key).
			Scan(&priorMeaning, &prior.TemplateID, &prior.TemplateRevision, &prior.HomeFolder, &prior.Group)
		if errors.Is(err, pgx.ErrNoRows) || err == nil && priorMeaning != meaning {
			return nil, ErrConflict
		}
		if err != nil {
			return nil, err
		}
		prior.Replayed = true
		return &prior, t.Tx.Commit(ctx)
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}
	tmpl, err := scanTemplate(t.Tx.QueryRow(ctx, `SELECT `+templateColumns+` WHERE t.template_id=$1 FOR SHARE OF t`, strings.ToLower(in.TemplateID)))
	if err != nil {
		return nil, err
	}
	if tmpl.State != "active" {
		return nil, ErrTemplateRetired
	}
	if tmpl.Revision != in.TemplateRevision {
		return nil, ErrRevision
	}
	out := &TemplateAccountResult{TemplateID: tmpl.ID, TemplateRevision: tmpl.Revision}
	root := tmpl.Root
	if tmpl.HomeFolders {
		name, ok := HomeFolderName(in.Label)
		if !ok {
			return nil, ErrTemplateInput
		}
		root = path.Join(tmpl.Root, name)
		if canonical, err := vpath.Canonical(root); err != nil || canonical != root {
			return nil, ErrTemplateInput
		}
		// The home folder is group-writable so its account, which did not
		// create it, may use it; it must not exist yet.
		mode := uint32(0o770)
		if _, err = t.ApplyPathCommand(ctx, "template-home-"+secure.Digest([]byte(key))[:40], PathCommand{Operation: "mkdir", Path: root, Mode: &mode}, maxEntries); err != nil {
			return nil, err
		}
		out.HomeFolder = root
	}
	var expires *time.Time
	if tmpl.LifetimeDays != nil {
		now, err := t.DatabaseTime(ctx)
		if err != nil {
			return nil, err
		}
		at := now.UTC().Truncate(time.Second).Add(time.Duration(*tmpl.LifetimeDays) * 24 * time.Hour)
		expires = &at
	}
	c, err := normalizeAccount(AccountCommand{Operation: "create", ID: strings.ToLower(in.ID), CredentialHash: in.CredentialHash,
		Policy: &AccountPolicy{Label: in.Label, Root: root, Permissions: tmpl.Permissions, ExpiresAt: expires}})
	if err != nil {
		return nil, ErrTemplateInput
	}
	r, err := t.changeAccount(ctx, key, c)
	if err != nil {
		return nil, err
	}
	out.AccountResult = *r
	if tmpl.Group != "" {
		// The new account joins the template's group in this transaction,
		// as an ordinary group revision with its own event.
		if err = t.joinGroup(ctx, tmpl.Group, r.Account.ID); err != nil {
			return nil, err
		}
		out.Group = tmpl.Group
	}
	if _, err = t.Tx.Exec(ctx, `INSERT INTO template_account_receipts(tenant_id,partner_id,actor_id,request_key,request_hash,template_id,template_revision,home_folder,group_id)
		VALUES($1,$2,$3,$4,$5,$6,$7,nullif($8,''),nullif($9,'')::uuid)`, t.Scope.Tenant, t.Scope.Partner, t.Actor, key, meaning, out.TemplateID, out.TemplateRevision,
		out.HomeFolder, out.Group); err != nil {
		return nil, constraintError(err)
	}
	if err = t.Reauthorize(ctx); err != nil {
		return nil, err
	}
	return out, t.Tx.Commit(ctx)
}

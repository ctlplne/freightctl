package store

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/ctlplne/freightctl/internal/vpath"
	"github.com/jackc/pgx/v5"
)

// One account may act for others in two ways. One that manages intake checks and
// releases the held files of every account. One that may operate carries out what
// others have approved: their deliveries and the runs of their workflows.
//
// Think of a deputy who signs "for" somebody: the paper is valid because of the
// other person's authority, and it says who held the pen. So the transaction
// signs the operator in as always, and then takes the place of the owner.
// Everything that guards what an owner does guards this too, among them that the
// owner's account is alive and has the same rights as when the file arrived or
// the delivery was approved. An owner whose sign-in ran out is alive as long as
// the partner's link rule says so (link_grace.go), because what they left behind
// must not wait for them. Every event carries operated_by.
//
// Only the held-check service and the delivery worker open such a transaction.

// ActsOnChecks says whether the account may work on other accounts' checks.
func (t *Transaction) ActsOnChecks() bool { return t.Root == "/" && t.Has("intake_manage") }

// Operates says whether the account may carry out what others have approved.
func (t *Transaction) Operates() bool { return t.Root == "/" && t.Has("operate") }

// CarriesOut says that this transaction carries out, in the owner's place, what
// the owner has approved.
func (t *Transaction) CarriesOut() bool { return t.Operator != "" && t.Scope.WorkOwner != "" }

// carried are the rights of an owner that sending needs, and fetched those that
// calendars need. The transaction has no others, so it can neither approve
// anything in the owner's name nor make a delivery, a connection or a schedule.
var (
	carried = []string{"read", "deliver", "workflow_execute"}
	fetched = []string{"read", "deliver", "workflow_execute", "write", "list", "check_run"}
)

// opensAll says whether the modes of files and folders do not bind this account.
// It is the one thing for which an operator uses the "admin" of an owner: what an
// administrator approved may be somebody else's file.
func (t *Transaction) opensAll() bool { return t.RequireOwner("admin") == nil }

// RequireOwner asks for a right on which something approved rests. An operator
// uses only the few rights of an owner that its work needs. Whether what the owner
// approved still stands is a question about all rights that the owner has today.
// Whoever changes something asks Require instead.
func (t *Transaction) RequireOwner(permission string) error {
	if slices.Contains(t.ownerHas, permission) {
		return nil
	}
	return t.Require(permission)
}

func (t *Transaction) actForOwner(ctx context.Context) error {
	owner, may := t.Scope.CheckOwner, t.ActsOnChecks()
	// Reading for a check, running it and releasing are the operator's to be
	// allowed; whatever a release then does is the owner's.
	mine := []string{"read", "check_run", "check_release"}
	if t.Scope.WorkOwner != "" {
		if owner != "" {
			return ErrForbidden
		}
		owner, may, mine = t.Scope.WorkOwner, t.Operates(), nil
	}
	if owner == "" || owner == t.Actor {
		return nil
	}
	if !ValidID(owner) {
		return ErrNotFound
	}
	if !may {
		return ErrForbidden
	}
	var has []string
	for _, grant := range mine {
		if t.Has(grant) {
			has = append(has, grant)
		}
	}
	var permissions []string
	var root string
	var revision int64
	var expires *time.Time
	var due bool
	err := t.Tx.QueryRow(ctx, `SELECT permissions,namespace_root,authority_revision,expires_at,`+useDueColumn("credentials.")+` FROM credentials WHERE actor_id=$1 AND tenant_id=$2 AND partner_id=$3 AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at>clock_timestamp() OR freightctl_links_until(tenant_id,partner_id,signed_in_at)>clock_timestamp()) AND freightctl_guest_live(tenant_id,partner_id,actor_id) AND freightctl_account_in_use(tenant_id,partner_id,actor_id)`, owner, t.Scope.Tenant, t.Scope.Partner).Scan(&permissions, &root, &revision, &expires, &due)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrState // nobody could answer for it any more
	}
	if err != nil {
		return err
	}
	if canonical, err := vpath.Canonical(root); err != nil || canonical != root || vpath.ControlPath(root) {
		return ErrIsolation
	}
	theirs := carried
	if t.Scope.WorkFetches {
		theirs = fetched
	}
	for _, p := range permissions {
		if t.Scope.WorkOwner != "" && slices.Contains(theirs, p) || t.Scope.CheckOwner != "" && !slices.Contains(mine, p) {
			has = append(has, p)
		}
	}
	t.Operator, t.Actor, t.Permissions, t.Root, t.AuthorityRevision, t.ExpiresAt, t.useDue = t.Actor, owner, has, root, revision, expires, due
	if t.Scope.WorkOwner != "" {
		t.ownerHas = permissions
	}
	place := &pgx.Batch{}
	place.Queue(`SELECT set_config('freightctl.actor_id',$1,true)`, owner)
	place.Queue(groupsQuery, owner).QueryRow(t.memberOf)
	place.Queue(byLinkRule)
	return t.Tx.SendBatch(ctx, place).Close()
}

// reauthorizeOperator asks again whether both may: the operator first, then
// the owner whose place it takes.
func (t *Transaction) reauthorizeOperator(ctx context.Context) error {
	again := &Transaction{Tx: t.Tx, Scope: t.Scope}
	if err := again.authenticate(ctx); err != nil {
		return err
	}
	if again.Actor != t.Operator {
		return ErrUnauthorized
	}
	if err := again.actForOwner(ctx); err != nil {
		return err
	}
	if again.Actor != t.Actor || again.AuthorityRevision != t.AuthorityRevision || !slices.Equal(again.Permissions, t.Permissions) {
		return ErrUnauthorized
	}
	return nil
}

// operatedBy adds the account that held the pen to an event.
func operatedBy(payload []byte, operator string) ([]byte, error) {
	payload = bytes.TrimSpace(payload)
	if len(payload) < 2 || payload[0] != '{' {
		return nil, ErrState
	}
	by, err := json.Marshal(map[string]string{"operated_by": operator})
	if err != nil || len(bytes.TrimSpace(payload[1:len(payload)-1])) == 0 {
		return by, err
	}
	return append(append(by[:len(by)-1:len(by)-1], ','), payload[1:]...), nil
}

// CheckOwner names the account that received a held file.
func (t *Transaction) CheckOwner(ctx context.Context, file string) (string, error) {
	var owner string
	err := t.Tx.QueryRow(ctx, `SELECT actor_id::text FROM file_checks WHERE file_id=$1`, file).Scan(&owner)
	if errors.Is(err, pgx.ErrNoRows) {
		err = ErrNotFound
	}
	return owner, err
}

// WaitingCheck is a held file that a worker can do something about.
type WaitingCheck struct {
	FileID, State string
	At            time.Time
}

// WaitingChecks lists held files of all accounts, the longest waiting first:
// new ones, failed ones with an attempt left, after a pause that grows, and
// ones whose worker is gone. With passed it lists what waits for a release
// as well.
func (t *Transaction) WaitingChecks(ctx context.Context, passed bool, after *WaitingCheck, limit int) ([]WaitingCheck, error) {
	if !t.ActsOnChecks() {
		return nil, ErrForbidden
	}
	if after == nil {
		after = &WaitingCheck{FileID: "00000000-0000-0000-0000-000000000000"}
	}
	rows, err := t.Tx.Query(ctx, `SELECT c.file_id::text,c.state,e.happened_at FROM file_checks c
		JOIN events e ON (e.tenant_id,e.partner_id,e.event_id)=(c.tenant_id,c.partner_id,c.changed_event_id)
		JOIN intake_policies p ON (p.tenant_id,p.partner_id,p.policy_id,p.version)=(c.tenant_id,c.partner_id,c.policy_id,c.policy_version)
		WHERE p.state IN ('active','output_active') AND (e.happened_at,c.file_id)>($2,$3::uuid) AND
		 (c.state='held' OR c.state='passed' AND $1 OR c.state='running' AND c.lease_until<=clock_timestamp() AND c.attempts<3
		  OR c.state='failed' AND c.attempts<3 AND e.happened_at<clock_timestamp()-c.attempts*interval '5 minutes')
		ORDER BY e.happened_at,c.file_id LIMIT $4`, passed, after.At, after.FileID, limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[WaitingCheck])
}

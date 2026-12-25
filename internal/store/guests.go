package store

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/vpath"
	"github.com/jackc/pgx/v5"
	"golang.org/x/text/unicode/norm"
)

// Temporary guest accounts (091_guest_accounts.sql). An account manager
// delegates to one regular account, the inviter, the right to invite guests
// into a listed set of folders with list, read and write at most, for a
// bounded number of days. The inviter invites a guest: one folder, its
// permissions and an expiry. The guest redeems a single-use invitation (a
// link secret plus a passcode) and receives its own credential, shown once.
// Recovery issues a new invitation whose redemption replaces the credential.
// The inviter or an account manager revokes. A guest authenticates only while
// it is unexpired and the delegation and the inviter's own current
// credential still cover its folder and permissions.

var (
	ErrGuestInput         = errors.New("invalid guest command")
	ErrGuestNotFound      = errors.New("no guest matches")
	ErrGuestDelegation    = errors.New("no current guest delegation covers this request")
	ErrGuestLimit         = errors.New("the delegation's guest limit is reached")
	ErrGuestClosed        = errors.New("this guest is expired, revoked, no longer covered or not in the state this operation requires")
	ErrInvitationNotFound = errors.New("no guest invitation matches")
	ErrInvitationExpired  = errors.New("this guest invitation has expired")
	ErrInvitationUsed     = errors.New("this guest invitation was already used or withdrawn")
	ErrInvitationNotReady = errors.New("this guest invitation's email is not confirmed sent yet")
	ErrInvitationLocked   = errors.New("this guest invitation is locked after five wrong passcodes")
	ErrInvitationPasscode = errors.New("guest invitation passcode not accepted")
	ErrInvitationInviter  = errors.New("this guest invitation no longer has its inviter's authority")
)

const (
	GuestMaxFolders      = 8
	GuestMaxDays         = 30
	GuestMaxPerInviter   = 50
	GuestMinLifetime     = time.Hour
	InvitationMinSeconds = 5 * 60
	InvitationMaxSeconds = 7 * 24 * 60 * 60
	guestMaxFailures     = 5
	guestListLimit       = 200
)

// GuestPermissions is everything a guest may ever hold.
var GuestPermissions = []string{"list", "read", "write"}

type GuestDelegationInput struct {
	InviterID   string   `json:"inviter_id"`
	Folders     []string `json:"folders"`
	Permissions []string `json:"permissions"`
	MaxDays     int      `json:"max_days"`
	MaxGuests   int      `json:"max_guests"`
}

type GuestDelegation struct {
	InviterID   string   `json:"inviter_id"`
	Folders     []string `json:"folders"`
	Permissions []string `json:"permissions"`
	MaxDays     int      `json:"max_days"`
	MaxGuests   int      `json:"max_guests"`
	State       string   `json:"state"`
	GrantedBy   string   `json:"granted_by"`
	Revision    int64    `json:"revision"`
	OpenGuests  int      `json:"open_guests"`
}

type GuestDelegationResult struct {
	Delegation GuestDelegation `json:"delegation"`
	Replayed   bool            `json:"replayed"`
}

type GuestInput struct {
	Label             string   `json:"label"`
	Root              string   `json:"namespace_root"`
	Permissions       []string `json:"permissions"`
	ExpiresInSeconds  int64    `json:"expires_in_seconds"`
	InvitationSeconds int64    `json:"invitation_expires_in_seconds"`
	// MailTo asks freightctl to email the invitation link to this address
	// itself (InviteMailedGuest). The passcode never goes in that email.
	MailTo string `json:"mail_to,omitempty"`
}

type GuestRecoverInput struct {
	InvitationSeconds int64 `json:"invitation_expires_in_seconds"`
	// MailTo emails the recovery invitation's link (RecoverMailedGuest).
	MailTo string `json:"mail_to,omitempty"`
}

type GuestInvitation struct {
	ID        string    `json:"id"`
	Purpose   string    `json:"purpose"`
	State     string    `json:"state"`
	Status    string    `json:"status"`
	Failures  int       `json:"passcode_failures"`
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at"`
	// Mail is freightctl's own email of the link, shown to the inviter; the
	// invitation cannot be redeemed until it is "sent".
	Mail *ShareMail `json:"mail,omitempty"`
}

// Guest is the inviter's (or account manager's) view. Status is derived:
// invited, active, expired, suspended (its delegation or inviter no longer
// covers it) or revoked.
type Guest struct {
	ID            string            `json:"id"`
	InviterID     string            `json:"inviter_id"`
	Label         string            `json:"label"`
	Root          string            `json:"namespace_root"`
	Permissions   []string          `json:"permissions"`
	CreatedAt     time.Time         `json:"created_at"`
	ExpiresAt     time.Time         `json:"expires_at"`
	State         string            `json:"state"`
	Status        string            `json:"status"`
	Revision      int64             `json:"revision"`
	LastOperation string            `json:"last_operation"`
	Invitations   []GuestInvitation `json:"invitations"`
}

// GuestIssue is shown once. The link secret and passcode are not stored; a
// replay returns the guest and invitation without them.
type GuestIssue struct {
	Guest      Guest           `json:"guest"`
	Invitation GuestInvitation `json:"invitation"`
	Secret     string          `json:"link_secret,omitempty"`
	Passcode   string          `json:"passcode,omitempty"`
	Replayed   bool            `json:"replayed"`
	// notification is the Message-ID a mailed invitation's email carries.
	notification string
}

// MailNotification is the Message-ID recorded for a freshly mailed
// invitation, or "" when freightctl was not asked to email it.
func (i *GuestIssue) MailNotification() string { return i.notification }

type GuestResult struct {
	Guest    Guest `json:"guest"`
	Replayed bool  `json:"replayed"`
}

// GuestOverview is what an account sees under Guests: its own delegation, if
// any, and the guests it may manage.
type GuestOverview struct {
	Delegation *GuestDelegation `json:"delegation"`
	Manager    bool             `json:"account_manager"`
	Guests     []Guest          `json:"guests"`
	// MailDomains are the domains freightctl may email an invitation to;
	// absent when this server does not email links. The API fills it in.
	MailDomains []string `json:"mail_domains,omitempty"`
}

// GuestRedemption is returned to the guest once. Credential is the new
// account credential; only its digest is stored.
type GuestRedemption struct {
	AccountID   string    `json:"account_id"`
	Tenant      string    `json:"tenant_id"`
	Partner     string    `json:"partner_id"`
	Label       string    `json:"label"`
	Root        string    `json:"namespace_root"`
	Permissions []string  `json:"permissions"`
	ExpiresAt   time.Time `json:"expires_at"`
	Purpose     string    `json:"purpose"`
}

func guestPermissions(in []string) ([]string, bool) {
	if len(in) < 1 || len(in) > len(GuestPermissions) {
		return nil, false
	}
	out := slices.Clone(in)
	slices.Sort(out)
	for i, p := range out {
		if !slices.Contains(GuestPermissions, p) || (i > 0 && out[i-1] == p) {
			return nil, false
		}
	}
	return out, true
}

func guestFolder(p string) bool {
	root, err := vpath.Canonical(p)
	return err == nil && root == p && !vpath.ControlPath(root)
}

func validGuestLabel(s string) bool {
	return s != "" && utf8.ValidString(s) && len(s) <= 128 && strings.TrimSpace(s) == s && norm.NFC.IsNormalString(s) && strings.IndexFunc(s, unicode.IsControl) < 0
}

func pathWithin(p, root string) bool {
	return root == "/" || p == root || strings.HasPrefix(p, root+"/")
}

func normalizeDelegation(in GuestDelegationInput) (GuestDelegationInput, error) {
	if !ValidID(in.InviterID) || in.MaxDays < 1 || in.MaxDays > GuestMaxDays || in.MaxGuests < 1 || in.MaxGuests > GuestMaxPerInviter ||
		len(in.Folders) < 1 || len(in.Folders) > GuestMaxFolders {
		return in, ErrGuestInput
	}
	in.InviterID = strings.ToLower(in.InviterID)
	perms, ok := guestPermissions(in.Permissions)
	if !ok {
		return in, ErrGuestInput
	}
	in.Permissions = perms
	folders := slices.Clone(in.Folders)
	slices.Sort(folders)
	for i, f := range folders {
		if !guestFolder(f) || (i > 0 && folders[i-1] == f) {
			return in, ErrGuestInput
		}
	}
	in.Folders = folders
	return in, nil
}

func (t *Transaction) guestBegin(ctx context.Context, key string) error {
	if !ValidBrowserOperationKey(key) {
		return ErrGuestInput
	}
	_, err := t.Tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, t.Scope.Tenant+":"+t.Scope.Partner+":guests")
	return err
}

func (t *Transaction) guestReplay(ctx context.Context, key, meaning string, out any) (bool, error) {
	var prior string
	var result []byte
	err := t.Tx.QueryRow(ctx, `SELECT request_hash,result FROM guest_commands WHERE actor_id=$1 AND request_key=$2`, t.Actor, key).Scan(&prior, &result)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if prior != meaning {
		return false, ErrConflict
	}
	if json.Unmarshal(result, out) != nil {
		return false, ErrIsolation
	}
	return true, nil
}

func (t *Transaction) guestReceipt(ctx context.Context, key, meaning, resource, event string, result any) error {
	b, err := json.Marshal(result)
	if err != nil {
		return err
	}
	_, err = t.Tx.Exec(ctx, `INSERT INTO guest_commands(tenant_id,partner_id,actor_id,request_key,request_hash,resource_id,event_id,result) VALUES($1,$2,$3,$4,$5,$6,$7,$8)`,
		t.Scope.Tenant, t.Scope.Partner, t.Actor, key, meaning, resource, event, b)
	return err
}

func (t *Transaction) accountManager() bool {
	return t.requireAccountManager() == nil
}

const delegationColumns = `inviter_id::text,folders,permissions,max_days,max_guests,state,granted_by::text,revision,
 (SELECT count(*) FROM guest_accounts g WHERE (g.tenant_id,g.partner_id,g.inviter_id)=(guest_delegations.tenant_id,guest_delegations.partner_id,guest_delegations.inviter_id) AND g.state IN ('invited','active') AND g.expires_at>clock_timestamp())`

func scanDelegation(row pgx.Row) (*GuestDelegation, error) {
	var d GuestDelegation
	err := row.Scan(&d.InviterID, &d.Folders, &d.Permissions, &d.MaxDays, &d.MaxGuests, &d.State, &d.GrantedBy, &d.Revision, &d.OpenGuests)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrGuestDelegation
	}
	return &d, err
}

func delegationPayload(d GuestDelegation, operation string) map[string]any {
	return map[string]any{"inviter_id": d.InviterID, "folders": d.Folders, "permissions": d.Permissions, "max_days": d.MaxDays, "max_guests": d.MaxGuests,
		"operation": operation, "state": d.State, "revision": d.Revision}
}

// SetGuestDelegation grants or replaces one inviter's delegation. Only an
// account manager may; the folders must exist inside the inviter's root.
func (s *Store) SetGuestDelegation(ctx context.Context, scope Scope, key string, in GuestDelegationInput) (*GuestDelegationResult, error) {
	in, err := normalizeDelegation(in)
	if err != nil {
		return nil, err
	}
	b, _ := json.Marshal(in)
	return s.changeDelegation(ctx, scope, key, secure.Digest(append([]byte("guest-delegation-set.v1\x00"), b...)), in.InviterID, &in)
}

// WithdrawGuestDelegation stops an inviter's delegation. Every guest it
// covers stops working at its next request.
func (s *Store) WithdrawGuestDelegation(ctx context.Context, scope Scope, key, inviter string) (*GuestDelegationResult, error) {
	if !ValidID(inviter) {
		return nil, ErrGuestInput
	}
	inviter = strings.ToLower(inviter)
	return s.changeDelegation(ctx, scope, key, secure.Digest([]byte("guest-delegation-withdraw.v1\x00"+inviter)), inviter, nil)
}

func (s *Store) changeDelegation(ctx context.Context, scope Scope, key, meaning, inviter string, in *GuestDelegationInput) (*GuestDelegationResult, error) {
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
	if err = t.guestBegin(ctx, key); err != nil {
		return nil, err
	}
	r := &GuestDelegationResult{}
	if replayed, err := t.guestReplay(ctx, key, meaning, r); err != nil || replayed {
		if err != nil {
			return nil, err
		}
		r.Replayed = true
		return r, t.Tx.Commit(ctx)
	}
	old, err := scanDelegation(t.Tx.QueryRow(ctx, `SELECT `+delegationColumns+` FROM guest_delegations WHERE inviter_id=$1 FOR UPDATE`, inviter))
	if err != nil && !errors.Is(err, ErrGuestDelegation) {
		return nil, err
	}
	var next GuestDelegation
	operation := "grant"
	if in == nil {
		if old == nil || old.State != "active" {
			return nil, ErrGuestDelegation
		}
		next = *old
		next.State, operation = "withdrawn", "withdraw"
	} else {
		var root string
		var revoked bool
		err = t.Tx.QueryRow(ctx, `SELECT namespace_root,revoked_at IS NOT NULL OR (expires_at IS NOT NULL AND expires_at<=clock_timestamp()) OR EXISTS(SELECT 1 FROM guest_accounts g WHERE g.guest_id=credentials.actor_id) FROM credentials WHERE actor_id=$1`, inviter).Scan(&root, &revoked)
		if errors.Is(err, pgx.ErrNoRows) || err == nil && revoked {
			return nil, ErrGuestInput
		}
		if err != nil {
			return nil, err
		}
		for _, f := range in.Folders {
			if !pathWithin(f, root) {
				return nil, ErrGuestInput
			}
			if f != "/" {
				var exists bool
				if err = t.Tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM namespace_entries WHERE path=$1 AND kind='dir' AND NOT deleted)`, f).Scan(&exists); err != nil {
					return nil, err
				}
				if !exists {
					return nil, ErrNotFound
				}
			}
		}
		next = GuestDelegation{InviterID: inviter, Folders: in.Folders, Permissions: in.Permissions, MaxDays: in.MaxDays, MaxGuests: in.MaxGuests, State: "active", Revision: 1}
		if old != nil {
			next.Revision, next.OpenGuests = old.Revision, old.OpenGuests
		}
	}
	next.GrantedBy = t.Actor
	if old != nil {
		next.Revision = old.Revision + 1
	}
	event, err := t.Append(ctx, "GuestDelegationChanged", inviter, delegationPayload(next, operation))
	if err != nil {
		return nil, err
	}
	if old == nil {
		_, err = t.Tx.Exec(ctx, `INSERT INTO guest_delegations(tenant_id,partner_id,inviter_id,folders,permissions,max_days,max_guests,state,operation,granted_by,revision,changed_event_id) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`,
			t.Scope.Tenant, t.Scope.Partner, inviter, next.Folders, next.Permissions, next.MaxDays, next.MaxGuests, next.State, operation, t.Actor, next.Revision, event)
	} else {
		_, err = t.Tx.Exec(ctx, `UPDATE guest_delegations SET folders=$2,permissions=$3,max_days=$4,max_guests=$5,state=$6,operation=$7,granted_by=$8,revision=$9,changed_event_id=$10 WHERE inviter_id=$1`,
			inviter, next.Folders, next.Permissions, next.MaxDays, next.MaxGuests, next.State, operation, t.Actor, next.Revision, event)
	}
	if err != nil {
		return nil, err
	}
	r.Delegation = next
	if err = t.guestReceipt(ctx, key, meaning, inviter, event, r); err != nil {
		return nil, err
	}
	return r, t.Tx.Commit(ctx)
}

// GuestDelegations lists every delegation for an account manager.
func (s *Store) GuestDelegations(ctx context.Context, scope Scope) ([]GuestDelegation, error) {
	t, err := s.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	if err = t.requireAccountManager(); err != nil {
		return nil, err
	}
	rows, err := t.Tx.Query(ctx, `SELECT `+delegationColumns+` FROM guest_delegations ORDER BY inviter_id LIMIT $1`, guestListLimit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []GuestDelegation{}
	for rows.Next() {
		d, err := scanDelegation(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *d)
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	rows.Close()
	return out, t.Tx.Commit(ctx)
}

const guestColumns = `guest_id::text,inviter_id::text,label,namespace_root,permissions,created_at,expires_at,state,revision,operation,
 freightctl_guest_covered(tenant_id,partner_id,inviter_id,namespace_root,permissions),clock_timestamp()`

func scanGuest(row pgx.Row) (*Guest, error) {
	var g Guest
	var covered bool
	var now time.Time
	err := row.Scan(&g.ID, &g.InviterID, &g.Label, &g.Root, &g.Permissions, &g.CreatedAt, &g.ExpiresAt, &g.State, &g.Revision, &g.LastOperation, &covered, &now)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrGuestNotFound
	}
	if err != nil {
		return nil, err
	}
	g.CreatedAt, g.ExpiresAt = g.CreatedAt.UTC(), g.ExpiresAt.UTC()
	switch {
	case g.State == "revoked":
		g.Status = "revoked"
	case !g.ExpiresAt.After(now):
		g.Status = "expired"
	case !covered:
		g.Status = "suspended"
	default:
		g.Status = g.State
	}
	g.Invitations = []GuestInvitation{}
	return &g, nil
}

func (t *Transaction) guestInvitations(ctx context.Context, id string) ([]GuestInvitation, error) {
	rows, err := t.Tx.Query(ctx, `SELECT invitation_id::text,purpose,state,failures,created_at,expires_at,clock_timestamp() FROM guest_invitations WHERE guest_id=$1 ORDER BY created_at DESC,invitation_id LIMIT 20`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []GuestInvitation{}
	for rows.Next() {
		var i GuestInvitation
		var now time.Time
		if err = rows.Scan(&i.ID, &i.Purpose, &i.State, &i.Failures, &i.CreatedAt, &i.ExpiresAt, &now); err != nil {
			return nil, err
		}
		i.CreatedAt, i.ExpiresAt = i.CreatedAt.UTC(), i.ExpiresAt.UTC()
		i.Status = i.State
		if i.State == "pending" && !i.ExpiresAt.After(now) {
			i.Status = "expired"
		}
		out = append(out, i)
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	rows.Close()
	for k := range out {
		if out[k].Mail, err = t.invitationMail(ctx, out[k].ID); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// invitationMail is the invitation's own email attempt as its inviter sees
// it, or nil when freightctl was not asked to email it (or the caller is not
// the inviter).
func (t *Transaction) invitationMail(ctx context.Context, id string) (*ShareMail, error) {
	m := &ShareMail{}
	err := t.Tx.QueryRow(ctx, `SELECT address,state,outcome FROM guest_invitation_mails WHERE invitation_id=$1`, id).Scan(&m.Address, &m.State, &m.Outcome)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return m, nil
}

// SettleGuestInvitationMail records how the relay answered an invitation's
// email: "sent" with the relay's 250, or "recalled" (relay_refused,
// relay_unavailable) after withdrawing the guest's pending invitation in the
// same transaction. The guest stays invited; Recover sends a new one.
func (s *Store) SettleGuestInvitationMail(ctx context.Context, scope Scope, guest, id, state, outcome string) error {
	if !ValidID(guest) || !ValidID(id) || state != "sent" && state != "recalled" {
		return ErrGuestInput
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	t, err := s.Begin(ctx, scope)
	if err != nil {
		return err
	}
	defer t.Tx.Rollback(ctx)
	if state == "recalled" {
		if _, err = t.Tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, t.Scope.Tenant+":"+t.Scope.Partner+":guests"); err != nil {
			return err
		}
		var pending bool
		if err = t.Tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM guest_invitations WHERE invitation_id=$1 AND guest_id=$2 AND inviter_id=$3 AND state='pending')`, id, guest, t.Actor).Scan(&pending); err != nil {
			return err
		}
		if pending {
			if err = t.withdrawPending(ctx, guest); err != nil {
				return err
			}
		}
	}
	settled, err := t.Append(ctx, "GuestInvitationMailSettled", id, map[string]string{"invitation_id": id, "state": state, "outcome": outcome})
	if err != nil {
		return err
	}
	tag, err := t.Tx.Exec(ctx, `UPDATE guest_invitation_mails SET state=$2,outcome=$3,settled_event_id=$4 WHERE invitation_id=$1 AND state='sending'`, id, state, outcome, settled)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return ErrInvitationNotFound
	}
	return t.Tx.Commit(ctx)
}

// visibleGuest reads a guest the caller invited, or any guest for an account
// manager.
func (t *Transaction) visibleGuest(ctx context.Context, id string, lock bool) (*Guest, error) {
	if !ValidID(id) {
		return nil, ErrGuestNotFound
	}
	q := `SELECT ` + guestColumns + ` FROM guest_accounts WHERE guest_id=$1 AND (inviter_id=$2 OR $3)`
	if lock {
		q += ` FOR UPDATE`
	}
	g, err := scanGuest(t.Tx.QueryRow(ctx, q, id, t.Actor, t.accountManager()))
	if err != nil {
		return nil, err
	}
	if g.Invitations, err = t.guestInvitations(ctx, id); err != nil {
		return nil, err
	}
	return g, nil
}

func guestPayload(g Guest) map[string]any {
	return map[string]any{"guest_id": g.ID, "inviter_id": g.InviterID, "label": g.Label, "namespace_root": g.Root, "permissions": g.Permissions,
		"expires_at": g.ExpiresAt, "operation": g.LastOperation, "state": g.State, "revision": g.Revision}
}

func invitationPayload(i GuestInvitation, guest string, revision int64, operation string, credential any) map[string]any {
	return map[string]any{"invitation_id": i.ID, "guest_id": guest, "purpose": i.Purpose, "expires_at": i.ExpiresAt, "failures": i.Failures,
		"operation": operation, "state": i.State, "revision": revision, "credential_sha256": credential}
}

// withdrawPending closes the guest's pending invitation, if any.
func (t *Transaction) withdrawPending(ctx context.Context, guest string) error {
	var i GuestInvitation
	var revision int64
	err := t.Tx.QueryRow(ctx, `SELECT invitation_id::text,purpose,failures,expires_at,revision FROM guest_invitations WHERE guest_id=$1 AND state='pending' FOR UPDATE`, guest).Scan(&i.ID, &i.Purpose, &i.Failures, &i.ExpiresAt, &revision)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	i.State = "withdrawn"
	event, err := t.Append(ctx, "GuestInvitationChanged", i.ID, invitationPayload(i, guest, revision+1, "withdraw", nil))
	if err != nil {
		return err
	}
	_, err = t.Tx.Exec(ctx, `UPDATE guest_invitations SET state='withdrawn',operation='withdraw',revision=$2,changed_event_id=$3 WHERE invitation_id=$1`, i.ID, revision+1, event)
	return err
}

// issueInvitation writes a pending invitation under the caller's exact
// current credential and returns its secrets once.
func (t *Transaction) issueInvitation(ctx context.Context, g *Guest, seconds int64) (*GuestIssue, string, error) {
	return t.issueInvitationWith(ctx, g, seconds, "", "", "")
}

// issueInvitationWith is issueInvitation with an optional link digest. An
// approved sign-up request passes its claim's digest: the person already
// holds that claim, so only a passcode is made and returned.
//
// mailTo, with domain naming the mail system, also records a "sending" email
// attempt with its GuestInvitationMailStarted event: for an ordinary
// invitation the email carries the new link; for an approved sign-up (with a
// link digest) the person already holds the link, and the email carries only
// the passcode. Either way the invitation stays shut until the attempt is
// sent.
func (t *Transaction) issueInvitationWith(ctx context.Context, g *Guest, seconds int64, linkDigest, mailTo, domain string) (*GuestIssue, string, error) {
	if mailTo != "" && (!ValidMailAddress(mailTo) || !ValidMailAddress("links@"+domain)) {
		return nil, "", ErrGuestInput
	}
	var credential string
	if err := t.Tx.QueryRow(ctx, `SELECT token_hash FROM credentials WHERE actor_id=$1`, t.Actor).Scan(&credential); err != nil {
		return nil, "", err
	}
	now, err := t.DatabaseTime(ctx)
	if err != nil {
		return nil, "", err
	}
	now = now.UTC().Truncate(time.Microsecond)
	expires := now.Add(time.Duration(seconds) * time.Second)
	if expires.After(g.ExpiresAt) {
		return nil, "", ErrGuestInput
	}
	secretDigest, secretText := linkDigest, ""
	if linkDigest == "" {
		secret, digest, err := secure.NewLinkSecret()
		if err != nil {
			return nil, "", err
		}
		defer secret.Close()
		secretDigest, secretText = digest, string(secret.Bytes)
	}
	passcode, passcodeDigest, err := secure.NewSharePasscode()
	if err != nil {
		return nil, "", err
	}
	defer passcode.Close()
	purpose := "invite"
	if g.State == "active" {
		purpose = "recover"
	}
	i := GuestInvitation{ID: secure.NewID(), Purpose: purpose, State: "pending", Status: "pending", CreatedAt: now, ExpiresAt: expires}
	event, err := t.Append(ctx, "GuestInvitationChanged", i.ID, invitationPayload(i, g.ID, 1, "issue", nil))
	if err != nil {
		return nil, "", err
	}
	if _, err = t.Tx.Exec(ctx, `INSERT INTO guest_invitations(tenant_id,partner_id,invitation_id,guest_id,inviter_id,credential_hash,authority_revision,purpose,secret_hash,passcode_hash,created_at,expires_at,failures,state,operation,revision,changed_event_id)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,0,'pending','issue',1,$13)`,
		t.Scope.Tenant, t.Scope.Partner, i.ID, g.ID, t.Actor, credential, t.AuthorityRevision, purpose, secretDigest, passcodeDigest, now, expires, event); err != nil {
		return nil, "", err
	}
	notification := ""
	if mailTo != "" {
		notification = "<" + secure.NewID() + "@" + domain + ">"
		started, err := t.Append(ctx, "GuestInvitationMailStarted", i.ID, map[string]string{"invitation_id": i.ID, "address": mailTo, "notification_id": notification})
		if err != nil {
			return nil, "", err
		}
		if _, err = t.Tx.Exec(ctx, `INSERT INTO guest_invitation_mails(tenant_id,partner_id,invitation_id,actor_id,address,notification_id,state,outcome,started_event_id)
			VALUES($1,$2,$3,$4,$5,$6,'sending','',$7)`, t.Scope.Tenant, t.Scope.Partner, i.ID, t.Actor, mailTo, notification, started); err != nil {
			return nil, "", err
		}
		i.Mail = &ShareMail{Address: mailTo, State: "sending"}
	}
	return &GuestIssue{Invitation: i, Secret: secretText, Passcode: string(passcode.Bytes), notification: notification}, event, nil
}

func validInvitationSeconds(seconds int64) bool {
	return seconds >= InvitationMinSeconds && seconds <= InvitationMaxSeconds
}

// InviteGuest creates a guest inside the caller's delegation and its first
// invitation. The link secret and passcode are returned once.
func (s *Store) InviteGuest(ctx context.Context, scope Scope, key string, in GuestInput) (*GuestIssue, error) {
	if in.MailTo != "" {
		return nil, ErrGuestInput
	}
	return s.inviteGuest(ctx, scope, key, in, "")
}

// InviteMailedGuest is InviteGuest for an invitation freightctl will email to
// in.MailTo: the invitation and its "sending" attempt commit together, and
// the invitation cannot be redeemed until SettleGuestInvitationMail records
// the relay's acceptance. domain names the mail system in the Message-ID.
func (s *Store) InviteMailedGuest(ctx context.Context, scope Scope, key string, in GuestInput, domain string) (*GuestIssue, error) {
	if !ValidMailAddress(in.MailTo) || !ValidMailAddress("links@"+domain) {
		return nil, ErrGuestInput
	}
	return s.inviteGuest(ctx, scope, key, in, domain)
}

func (s *Store) inviteGuest(ctx context.Context, scope Scope, key string, in GuestInput, domain string) (*GuestIssue, error) {
	perms, ok := guestPermissions(in.Permissions)
	if !ok || !validGuestLabel(in.Label) || !guestFolder(in.Root) || in.ExpiresInSeconds < int64(GuestMinLifetime/time.Second) ||
		in.ExpiresInSeconds > GuestMaxDays*24*60*60 || !validInvitationSeconds(in.InvitationSeconds) || in.InvitationSeconds > in.ExpiresInSeconds {
		return nil, ErrGuestInput
	}
	in.Permissions = perms
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	t, err := s.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	if err = t.guestBegin(ctx, key); err != nil {
		return nil, err
	}
	b, _ := json.Marshal(in)
	meaning := secure.Digest(append([]byte("guest-invite.v1\x00"), b...))
	var prior GuestIssue
	if replayed, err := t.guestReplay(ctx, key, meaning, &prior); err != nil || replayed {
		if err != nil {
			return nil, err
		}
		g, err := t.visibleGuest(ctx, prior.Guest.ID, false)
		if err != nil {
			return nil, err
		}
		if prior.Invitation.Mail, err = t.invitationMail(ctx, prior.Invitation.ID); err != nil {
			return nil, err
		}
		return &GuestIssue{Guest: *g, Invitation: prior.Invitation, Replayed: true}, t.Tx.Commit(ctx)
	}
	d, err := scanDelegation(t.Tx.QueryRow(ctx, `SELECT `+delegationColumns+` FROM guest_delegations WHERE inviter_id=$1 FOR SHARE`, t.Actor))
	if err != nil {
		return nil, err
	}
	if d.State != "active" || in.ExpiresInSeconds > int64(d.MaxDays)*24*60*60 {
		return nil, ErrGuestDelegation
	}
	var covered bool
	if err = t.Tx.QueryRow(ctx, `SELECT freightctl_guest_covered($1,$2,$3,$4,$5)`, t.Scope.Tenant, t.Scope.Partner, t.Actor, in.Root, in.Permissions).Scan(&covered); err != nil {
		return nil, err
	}
	if !covered {
		return nil, ErrGuestDelegation
	}
	if in.Root != "/" {
		var exists bool
		if err = t.Tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM namespace_entries WHERE path=$1 AND kind='dir' AND NOT deleted)`, in.Root).Scan(&exists); err != nil {
			return nil, err
		}
		if !exists {
			return nil, ErrNotFound
		}
	}
	if d.OpenGuests >= d.MaxGuests {
		return nil, ErrGuestLimit
	}
	now, err := t.DatabaseTime(ctx)
	if err != nil {
		return nil, err
	}
	now = now.UTC().Truncate(time.Microsecond)
	g := &Guest{ID: secure.NewID(), InviterID: t.Actor, Label: in.Label, Root: in.Root, Permissions: in.Permissions, CreatedAt: now,
		ExpiresAt: now.Add(time.Duration(in.ExpiresInSeconds) * time.Second), State: "invited", Status: "invited", Revision: 1, LastOperation: "invite"}
	event, err := t.Append(ctx, "GuestAccountChanged", g.ID, guestPayload(*g))
	if err != nil {
		return nil, err
	}
	if _, err = t.Tx.Exec(ctx, `INSERT INTO guest_accounts(tenant_id,partner_id,guest_id,inviter_id,label,namespace_root,permissions,created_at,expires_at,state,operation,revision,changed_event_id) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,'invited','invite',1,$10)`,
		t.Scope.Tenant, t.Scope.Partner, g.ID, t.Actor, g.Label, g.Root, g.Permissions, g.CreatedAt, g.ExpiresAt, event); err != nil {
		return nil, err
	}
	issue, _, err := t.issueInvitationWith(ctx, g, in.InvitationSeconds, "", in.MailTo, domain)
	if err != nil {
		return nil, err
	}
	g.Invitations = []GuestInvitation{issue.Invitation}
	issue.Guest = *g
	if err = t.guestReceipt(ctx, key, meaning, g.ID, event, GuestIssue{Guest: Guest{ID: g.ID}, Invitation: issue.Invitation}); err != nil {
		return nil, err
	}
	return issue, t.Tx.Commit(ctx)
}

// RecoverGuest issues a recovery invitation for an active guest. Redeeming it
// replaces the guest's credential; the old one stops at that moment. A
// pending invitation for the guest is withdrawn first.
func (s *Store) RecoverGuest(ctx context.Context, scope Scope, key, id string, in GuestRecoverInput) (*GuestIssue, error) {
	if in.MailTo != "" {
		return nil, ErrGuestInput
	}
	return s.reissueGuestInvitation(ctx, scope, key, id, in, "", "active", "guest-recover.v1")
}

// RecoverMailedGuest is RecoverGuest for a recovery invitation freightctl
// will email to in.MailTo, held shut until the relay takes the email.
func (s *Store) RecoverMailedGuest(ctx context.Context, scope Scope, key, id string, in GuestRecoverInput, domain string) (*GuestIssue, error) {
	if !ValidMailAddress(in.MailTo) || !ValidMailAddress("links@"+domain) {
		return nil, ErrGuestInput
	}
	return s.reissueGuestInvitation(ctx, scope, key, id, in, domain, "active", "guest-recover.v1")
}

// ReinviteGuest replaces an unused invitation without replacing the guest
// account. Only the original inviter can do this while the guest is pending.
func (s *Store) ReinviteGuest(ctx context.Context, scope Scope, key, id string, in GuestRecoverInput) (*GuestIssue, error) {
	if in.MailTo != "" {
		return nil, ErrGuestInput
	}
	return s.reissueGuestInvitation(ctx, scope, key, id, in, "", "invited", "guest-reinvite.v1")
}

// ReinviteMailedGuest holds the new invitation until the relay accepts its
// email. A mail refusal withdraws this link but leaves the guest pending.
func (s *Store) ReinviteMailedGuest(ctx context.Context, scope Scope, key, id string, in GuestRecoverInput, domain string) (*GuestIssue, error) {
	if !ValidMailAddress(in.MailTo) || !ValidMailAddress("links@"+domain) {
		return nil, ErrGuestInput
	}
	return s.reissueGuestInvitation(ctx, scope, key, id, in, domain, "invited", "guest-reinvite.v1")
}

func (s *Store) reissueGuestInvitation(ctx context.Context, scope Scope, key, id string, in GuestRecoverInput, domain, expectedState, operation string) (*GuestIssue, error) {
	if !ValidID(id) || !validInvitationSeconds(in.InvitationSeconds) {
		return nil, ErrGuestInput
	}
	id = strings.ToLower(id)
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	t, err := s.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	if err = t.guestBegin(ctx, key); err != nil {
		return nil, err
	}
	text := operation + "\x00" + id + "\x00" + strconv.FormatInt(in.InvitationSeconds, 10)
	if in.MailTo != "" {
		text += "\x00" + in.MailTo
	}
	meaning := secure.Digest([]byte(text))
	var prior GuestIssue
	if replayed, err := t.guestReplay(ctx, key, meaning, &prior); err != nil || replayed {
		if err != nil {
			return nil, err
		}
		g, err := t.visibleGuest(ctx, id, false)
		if err != nil {
			return nil, err
		}
		if prior.Invitation.Mail, err = t.invitationMail(ctx, prior.Invitation.ID); err != nil {
			return nil, err
		}
		return &GuestIssue{Guest: *g, Invitation: prior.Invitation, Replayed: true}, t.Tx.Commit(ctx)
	}
	g, err := scanGuest(t.Tx.QueryRow(ctx, `SELECT `+guestColumns+` FROM guest_accounts WHERE guest_id=$1 AND inviter_id=$2 FOR UPDATE`, id, t.Actor))
	if err != nil {
		return nil, err
	}
	if g.Status != expectedState {
		return nil, ErrGuestClosed
	}
	if err = t.withdrawPending(ctx, id); err != nil {
		return nil, err
	}
	issue, event, err := t.issueInvitationWith(ctx, g, in.InvitationSeconds, "", in.MailTo, domain)
	if err != nil {
		return nil, err
	}
	if err = t.guestReceipt(ctx, key, meaning, issue.Invitation.ID, event, GuestIssue{Guest: Guest{ID: g.ID}, Invitation: issue.Invitation}); err != nil {
		return nil, err
	}
	full, err := t.visibleGuest(ctx, id, false)
	if err != nil {
		return nil, err
	}
	issue.Guest = *full
	return issue, t.Tx.Commit(ctx)
}

// RevokeGuest closes a guest for good: its pending invitation is withdrawn
// and, if it has a credential, that credential is revoked in the same event.
// The inviter or an account manager may revoke.
func (s *Store) RevokeGuest(ctx context.Context, scope Scope, key, id string) (*GuestResult, error) {
	if !ValidID(id) {
		return nil, ErrGuestInput
	}
	id = strings.ToLower(id)
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	t, err := s.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	if err = t.guestBegin(ctx, key); err != nil {
		return nil, err
	}
	meaning := secure.Digest([]byte("guest-revoke.v1\x00" + id))
	var prior GuestResult
	if replayed, err := t.guestReplay(ctx, key, meaning, &prior); err != nil || replayed {
		if err != nil {
			return nil, err
		}
		g, err := t.visibleGuest(ctx, id, false)
		if err != nil {
			return nil, err
		}
		return &GuestResult{Guest: *g, Replayed: true}, t.Tx.Commit(ctx)
	}
	g, err := t.visibleGuest(ctx, id, true)
	if err != nil {
		return nil, err
	}
	if g.State == "revoked" {
		return nil, ErrGuestClosed
	}
	if err = t.withdrawPending(ctx, id); err != nil {
		return nil, err
	}
	g.State, g.LastOperation = "revoked", "revoke"
	g.Revision++
	event, err := t.Append(ctx, "GuestAccountChanged", id, guestPayload(*g))
	if err != nil {
		return nil, err
	}
	if _, err = t.Tx.Exec(ctx, `UPDATE guest_accounts SET state='revoked',operation='revoke',revision=$2,changed_event_id=$3 WHERE guest_id=$1`, id, g.Revision, event); err != nil {
		return nil, err
	}
	var issued bool
	if err = t.Tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM credentials WHERE actor_id=$1 AND revoked_at IS NULL)`, id).Scan(&issued); err != nil {
		return nil, err
	}
	if issued {
		if _, err = t.Tx.Exec(ctx, `INSERT INTO guest_credentials(tenant_id,partner_id,guest_id,revision,operation,credential_hash,event_id) VALUES($1,$2,$3,$4,'revoke',NULL,$5)`,
			t.Scope.Tenant, t.Scope.Partner, id, g.Revision, event); err != nil {
			return nil, err
		}
	}
	if err = t.guestReceipt(ctx, key, meaning, id, event, GuestResult{Guest: Guest{ID: id}}); err != nil {
		return nil, err
	}
	full, err := t.visibleGuest(ctx, id, false)
	if err != nil {
		return nil, err
	}
	return &GuestResult{Guest: *full}, t.Tx.Commit(ctx)
}

// Guests returns the caller's own delegation and the guests it may manage:
// the ones it invited, or every guest for an account manager.
func (s *Store) Guests(ctx context.Context, scope Scope) (*GuestOverview, error) {
	t, err := s.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	out := &GuestOverview{Manager: t.accountManager(), Guests: []Guest{}}
	d, err := scanDelegation(t.Tx.QueryRow(ctx, `SELECT `+delegationColumns+` FROM guest_delegations WHERE inviter_id=$1`, t.Actor))
	if err == nil {
		out.Delegation = d
	} else if !errors.Is(err, ErrGuestDelegation) {
		return nil, err
	}
	if out.Delegation == nil && !out.Manager {
		return out, t.Tx.Commit(ctx)
	}
	rows, err := t.Tx.Query(ctx, `SELECT `+guestColumns+` FROM guest_accounts WHERE inviter_id=$1 OR $2 ORDER BY created_at DESC,guest_id LIMIT $3`, t.Actor, out.Manager, guestListLimit)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		g, err := scanGuest(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		out.Guests = append(out.Guests, *g)
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		return nil, err
	}
	for i := range out.Guests {
		if out.Guests[i].Invitations, err = t.guestInvitations(ctx, out.Guests[i].ID); err != nil {
			return nil, err
		}
	}
	return out, t.Tx.Commit(ctx)
}

// GuestStatus returns one guest with its recent invitations.
func (s *Store) GuestStatus(ctx context.Context, scope Scope, id string) (*Guest, error) {
	t, err := s.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	g, err := t.visibleGuest(ctx, strings.ToLower(id), false)
	if err != nil {
		return nil, err
	}
	return g, t.Tx.Commit(ctx)
}

// GuestInvitationScope turns a presented invitation link into its inviter's
// scope: the credential digest and authority revision recorded when it was
// issued. Begin then proves that the inviter still has that authority, and
// either still that credential or the cover of the partner's link rule
// (link_grace.go), or the invitation does not work.
func (s *Store) GuestInvitationScope(ctx context.Context, tenant, partner, id, secretDigest string) (Scope, error) {
	if !ValidID(tenant) || !ValidID(partner) || !ValidID(id) || len(secretDigest) != 64 {
		return Scope{}, ErrInvitationNotFound
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	scope := Scope{Tenant: tenant, Partner: partner, ShareSecretHash: secretDigest}
	tx, err := s.scopedTransaction(ctx, scope, pgx.TxOptions{AccessMode: pgx.ReadOnly})
	if err != nil {
		return Scope{}, err
	}
	defer tx.Rollback(ctx)
	err = tx.QueryRow(ctx, `SELECT credential_hash,authority_revision,inviter_id::text FROM guest_invitations WHERE invitation_id=$1 AND secret_hash=$2`, id, secretDigest).Scan(&scope.TokenHash, &scope.AuthorityRevision, &scope.Creator)
	if errors.Is(err, pgx.ErrNoRows) {
		return Scope{}, ErrInvitationNotFound
	}
	if err != nil {
		return Scope{}, err
	}
	return scope, tx.Commit(ctx)
}

// RedeemGuestInvitation checks the passcode and, if it is right, issues or
// replaces the guest's credential in one transaction under the inviter's
// current credential. The new credential is returned once in a protected
// buffer the caller must close. A wrong passcode is counted and committed;
// the fifth locks the invitation.
func (s *Store) RedeemGuestInvitation(ctx context.Context, tenant, partner, id, secretDigest, passcode string) (*GuestRedemption, *secure.Secret, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	scope, err := s.GuestInvitationScope(ctx, tenant, partner, id, secretDigest)
	if err != nil {
		return nil, nil, err
	}
	t, err := s.Begin(ctx, scope)
	if errors.Is(err, ErrUnauthorized) {
		return nil, nil, ErrInvitationInviter
	}
	if err != nil {
		return nil, nil, err
	}
	defer t.Tx.Rollback(ctx)
	if _, err = t.Tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, t.Scope.Tenant+":"+t.Scope.Partner+":guests"); err != nil {
		return nil, nil, err
	}
	var i GuestInvitation
	var guest, passcodeHash string
	var revision int64
	var now time.Time
	err = t.Tx.QueryRow(ctx, `SELECT invitation_id::text,guest_id::text,purpose,state,failures,created_at,expires_at,revision,passcode_hash,clock_timestamp() FROM guest_invitations WHERE invitation_id=$1 AND secret_hash=$2 AND inviter_id=$3 FOR UPDATE`,
		id, secretDigest, t.Actor).Scan(&i.ID, &guest, &i.Purpose, &i.State, &i.Failures, &i.CreatedAt, &i.ExpiresAt, &revision, &passcodeHash, &now)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil, ErrInvitationNotFound
	}
	if err != nil {
		return nil, nil, err
	}
	switch {
	case i.State == "locked":
		return nil, nil, ErrInvitationLocked
	case i.State != "pending":
		return nil, nil, ErrInvitationUsed
	case !i.ExpiresAt.After(now):
		return nil, nil, ErrInvitationExpired
	}
	// An invitation freightctl was asked to email opens only once the relay
	// took the email; until then not even a passcode is counted.
	if mail, err := t.invitationMail(ctx, i.ID); err != nil {
		return nil, nil, err
	} else if mail != nil && mail.State != "sent" {
		return nil, nil, ErrInvitationNotReady
	}
	digest, ok := secure.SharePasscodeDigest(passcode)
	if !ok || !secure.EqualDigest(digest, passcodeHash) {
		i.Failures++
		i.State = "pending"
		if i.Failures >= guestMaxFailures {
			i.State = "locked"
		}
		event, err := t.Append(ctx, "GuestInvitationChanged", i.ID, invitationPayload(i, guest, revision+1, "fail", nil))
		if err != nil {
			return nil, nil, err
		}
		if _, err = t.Tx.Exec(ctx, `UPDATE guest_invitations SET failures=$2,state=$3,operation='fail',revision=$4,changed_event_id=$5 WHERE invitation_id=$1`, i.ID, i.Failures, i.State, revision+1, event); err != nil {
			return nil, nil, err
		}
		if err = t.Tx.Commit(ctx); err != nil {
			return nil, nil, err
		}
		if i.State == "locked" {
			return nil, nil, ErrInvitationLocked
		}
		return nil, nil, ErrInvitationPasscode
	}
	g, err := scanGuest(t.Tx.QueryRow(ctx, `SELECT `+guestColumns+` FROM guest_accounts WHERE guest_id=$1 AND inviter_id=$2 FOR UPDATE`, guest, t.Actor))
	if err != nil {
		return nil, nil, err
	}
	if g.Status != "invited" && g.Status != "active" {
		return nil, nil, ErrGuestClosed
	}
	credential, credentialDigest, err := secure.NewAccountCredential()
	if err != nil {
		return nil, nil, err
	}
	ok = false
	defer func() {
		if !ok {
			credential.Close()
		}
	}()
	i.State, i.Failures = "redeemed", 0
	event, err := t.Append(ctx, "GuestInvitationChanged", i.ID, invitationPayload(i, guest, revision+1, "redeem", credentialDigest))
	if err != nil {
		return nil, nil, err
	}
	if _, err = t.Tx.Exec(ctx, `UPDATE guest_invitations SET failures=0,state='redeemed',operation='redeem',revision=$2,changed_event_id=$3 WHERE invitation_id=$1`, i.ID, revision+1, event); err != nil {
		return nil, nil, err
	}
	operation := "issue"
	if g.State == "active" {
		operation = "rotate"
	}
	g.Revision++
	if _, err = t.Tx.Exec(ctx, `UPDATE guest_accounts SET state='active',operation='redeem',revision=$2,changed_event_id=$3 WHERE guest_id=$1`, guest, g.Revision, event); err != nil {
		return nil, nil, err
	}
	if _, err = t.Tx.Exec(ctx, `INSERT INTO guest_credentials(tenant_id,partner_id,guest_id,revision,operation,credential_hash,event_id) VALUES($1,$2,$3,$4,$5,$6,$7)`,
		t.Scope.Tenant, t.Scope.Partner, guest, g.Revision, operation, credentialDigest, event); err != nil {
		return nil, nil, err
	}
	if err = t.Tx.Commit(ctx); err != nil {
		return nil, nil, err
	}
	ok = true
	return &GuestRedemption{AccountID: guest, Tenant: t.Scope.Tenant, Partner: t.Scope.Partner, Label: g.Label, Root: g.Root, Permissions: g.Permissions,
		ExpiresAt: g.ExpiresAt, Purpose: i.Purpose}, credential, nil
}

package store

import (
	"context"
	"encoding/json"
	"errors"
	"net/mail"
	"strings"
	"time"
	"unicode"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/jackc/pgx/v5"
)

// Self-service sign-up for guest accounts (150_guest_registration.sql).
//
// An inviter with an active guest delegation publishes a sign-up form for one
// delegated folder: the permissions and lifetime a guest from it gets, how
// long the form stays open and how many requests it takes. Anyone with the
// form's link (a 256-bit secret, shown once) can ask for access by giving a
// name, an email address, an organization and a message. They receive a
// claim (another 256-bit secret, shown once) and nothing else: asking grants
// nothing. The inviter approves or declines each request; an account manager
// may also decline. Approval invites exactly the person who asked, as an
// ordinary guest whose invitation link secret is their claim, and returns a
// passcode once. The inviter sends the passcode by another route to the
// contact the person gave, and the person redeems claim plus passcode for
// their own credential through the ordinary invitation redemption. Reaching
// the person where they said they are is the identity check.
//
// A form borrows its inviter's authority stamp (authority revision), not the
// exact credential, so it survives the inviter's renewed sign-ins and stops
// when what the inviter may do changes. Its submissions run as the inviter's
// current credential carrying that stamp, which Begin re-proves.

var (
	ErrRegistrationInput        = errors.New("invalid guest sign-up command")
	ErrRegistrationFormNotFound = errors.New("no guest sign-up form matches")
	ErrRegistrationFormClosed   = errors.New("this guest sign-up form is closed or expired")
	ErrRegistrationFormFull     = errors.New("this guest sign-up form has taken every request it allows")
	ErrRegistrationUnavailable  = errors.New("this guest sign-up form no longer has its inviter's authority")
	ErrRegistrationFormLimit    = errors.New("an inviter may have at most 20 open guest sign-up forms")
	// ErrRegistrationProofWeak: the request's proof of work has fewer zero
	// bits than the form asks for now; read the form again and solve it
	// with its current proof_bits.
	ErrRegistrationProofWeak  = errors.New("this sign-up request's proof of work is weaker than the form now asks for")
	ErrRegistrationNotFound   = errors.New("no guest sign-up request matches")
	ErrRegistrationDecided    = errors.New("this guest sign-up request was already decided")
	ErrRegistrationExpired    = errors.New("this guest sign-up request has expired")
	ErrRegistrationNotInviter = errors.New("only the inviter whose form received a sign-up request can approve it")
	// ErrRegistrationMailRecipient: the request's address is not one this
	// server may email; nothing was approved.
	ErrRegistrationMailRecipient = errors.New("this server may not email that sign-up request's address")
)

const (
	RegistrationMaxRequests     = 200
	RegistrationMaxOpenForms    = 20
	RegistrationMinLifetime     = time.Hour
	RegistrationMaxFormLifetime = 30 * 24 * time.Hour
	RegistrationRequestLifetime = 7 * 24 * time.Hour
	registrationMessageMax      = 2000
	registrationFormListLimit   = 100
	registrationListLimit       = 200
)

type GuestRegistrationFormInput struct {
	Label            string   `json:"label"`
	Root             string   `json:"namespace_root"`
	Permissions      []string `json:"permissions"`
	GuestSeconds     int64    `json:"guest_expires_in_seconds"`
	ExpiresInSeconds int64    `json:"expires_in_seconds"`
	MaxRequests      int      `json:"max_requests"`
}

// GuestRegistrationForm is the inviter's (or account manager's) view. Status
// is derived: open, full, expired, unavailable (the inviter's authority or
// delegation no longer covers it) or closed.
type GuestRegistrationForm struct {
	ID            string    `json:"id"`
	InviterID     string    `json:"inviter_id"`
	Label         string    `json:"label"`
	Root          string    `json:"namespace_root"`
	Permissions   []string  `json:"permissions"`
	GuestSeconds  int64     `json:"guest_expires_in_seconds"`
	CreatedAt     time.Time `json:"created_at"`
	ExpiresAt     time.Time `json:"expires_at"`
	MaxRequests   int       `json:"max_requests"`
	Requests      int       `json:"requests"`
	Pending       int       `json:"pending_requests"`
	State         string    `json:"state"`
	Status        string    `json:"status"`
	Revision      int64     `json:"revision"`
	LastOperation string    `json:"last_operation"`
}

// GuestRegistrationFormIssue is shown once. The link secret is not stored; a
// replay returns the form without it.
type GuestRegistrationFormIssue struct {
	Form     GuestRegistrationForm `json:"form"`
	Secret   string                `json:"link_secret,omitempty"`
	Replayed bool                  `json:"replayed"`
}

type GuestRegistrationFormResult struct {
	Form     GuestRegistrationForm `json:"form"`
	Replayed bool                  `json:"replayed"`
}

// GuestRegistrationRequest is what the inviter decides on. Status is
// pending, expired (pending past its seven days), approved or declined.
type GuestRegistrationRequest struct {
	ID           string     `json:"id"`
	FormID       string     `json:"form_id"`
	FormLabel    string     `json:"form_label"`
	InviterID    string     `json:"inviter_id"`
	Ordinal      int        `json:"ordinal"`
	Name         string     `json:"name"`
	Email        string     `json:"email"`
	Organization string     `json:"organization"`
	Message      string     `json:"message"`
	CreatedAt    time.Time  `json:"created_at"`
	ExpiresAt    time.Time  `json:"expires_at"`
	State        string     `json:"state"`
	Status       string     `json:"status"`
	DecidedBy    *string    `json:"decided_by"`
	DecidedAt    *time.Time `json:"decided_at"`
	GuestID      *string    `json:"guest_id"`
	InvitationID *string    `json:"invitation_id"`
	Revision     int64      `json:"revision"`
}

type GuestRegistrationOverview struct {
	Manager  bool                       `json:"account_manager"`
	Inviter  bool                       `json:"inviter"`
	Forms    []GuestRegistrationForm    `json:"forms"`
	Requests []GuestRegistrationRequest `json:"requests"`
}

type GuestRegistrationApproveInput struct {
	InvitationSeconds int64 `json:"invitation_expires_in_seconds"`
	// MailPasscode has freightctl email the passcode, and only the passcode,
	// to the address the person gave (ApproveMailedGuestRegistration). They
	// already hold the link: reaching them at that address is the check.
	MailPasscode bool `json:"mail_passcode,omitempty"`
}

// GuestRegistrationApproval is shown once to the approving inviter. The
// passcode is not stored; a replay returns the request, guest and invitation
// without it.
type GuestRegistrationApproval struct {
	Request    GuestRegistrationRequest `json:"request"`
	Guest      Guest                    `json:"guest"`
	Invitation GuestInvitation          `json:"invitation"`
	Passcode   string                   `json:"passcode,omitempty"`
	Replayed   bool                     `json:"replayed"`
	// notification is the Message-ID a mailed approval's email carries.
	notification string
}

// MailNotification is the Message-ID recorded for a freshly mailed approval,
// empty when the inviter passes the passcode on themselves.
func (a *GuestRegistrationApproval) MailNotification() string { return a.notification }

type GuestRegistrationRequestResult struct {
	Request  GuestRegistrationRequest `json:"request"`
	Replayed bool                     `json:"replayed"`
}

// PublicGuestRegistrationForm is everything a person with the link sees
// before asking: never the folder, the inviter or other requests.
type PublicGuestRegistrationForm struct {
	ID           string    `json:"id"`
	Label        string    `json:"label"`
	Permissions  []string  `json:"permissions"`
	GuestSeconds int64     `json:"guest_expires_in_seconds"`
	ExpiresAt    time.Time `json:"expires_at"`
	// ProofBits is how many leading zero bits a request's proof of work
	// needs now (SignupProofBits).
	ProofBits int `json:"proof_bits"`
}

// Sign-up proof difficulty rises with use, like a turnstile that stiffens
// as a crowd pushes through. A form asks for MinSignupProofBits, plus one
// bit each time the requests it accepted in the last ten minutes double
// past eight, up to MaxSignupProofBits. One more bit doubles the work, so
// a sender flooding a form pays twice as much for each next batch, while a
// person asking alone waits only a moment. Only accepted requests count,
// so nobody can raise the price without doing the work through a valid
// link.
const (
	MinSignupProofBits = 16
	MaxSignupProofBits = 22
	signupLoadWindow   = 10 * time.Minute
)

// SignupProofBits is the difficulty for a form that accepted recent
// requests in the last ten minutes.
func SignupProofBits(recent int) int {
	bits := MinSignupProofBits
	for n := recent; n >= 8 && bits < MaxSignupProofBits; n /= 2 {
		bits++
	}
	return bits
}

// signupProofBits reads a form's recent load and returns its difficulty.
func (t *Transaction) signupProofBits(ctx context.Context, form string) (int, error) {
	var recent int
	err := t.Tx.QueryRow(ctx, `SELECT count(*) FROM guest_registration_requests WHERE form_id=$1 AND created_at>clock_timestamp()-$2::bigint*interval '1 second'`,
		form, int64(signupLoadWindow/time.Second)).Scan(&recent)
	return SignupProofBits(recent), err
}

type GuestRegistrationInput struct {
	Name         string `json:"name"`
	Email        string `json:"email"`
	Organization string `json:"organization"`
	Message      string `json:"message"`
}

type GuestRegistrationReceipt struct {
	RequestID string    `json:"request_id"`
	FormID    string    `json:"form_id"`
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at"`
	Replayed  bool      `json:"replayed"`
}

// GuestRegistrationStatus is what the claim shows its holder: the decision
// and, once approved, the invitation the claim now opens.
type GuestRegistrationStatus struct {
	RequestID  string                       `json:"request_id"`
	State      string                       `json:"state"`
	Status     string                       `json:"status"`
	CreatedAt  time.Time                    `json:"created_at"`
	ExpiresAt  time.Time                    `json:"expires_at"`
	Invitation *GuestRegistrationInvitation `json:"invitation"`
}

type GuestRegistrationInvitation struct {
	ID        string    `json:"id"`
	Status    string    `json:"status"`
	ExpiresAt time.Time `json:"expires_at"`
}

func normalizeRegistrationForm(in GuestRegistrationFormInput) (GuestRegistrationFormInput, bool) {
	perms, ok := guestPermissions(in.Permissions)
	if !ok || !validGuestLabel(in.Label) || !validFormText(in.Label, 128, false) || !guestFolder(in.Root) ||
		in.GuestSeconds < int64(GuestMinLifetime/time.Second) || in.GuestSeconds > GuestMaxDays*24*60*60 ||
		in.ExpiresInSeconds < int64(RegistrationMinLifetime/time.Second) || in.ExpiresInSeconds > int64(RegistrationMaxFormLifetime/time.Second) ||
		in.MaxRequests < 1 || in.MaxRequests > RegistrationMaxRequests {
		return in, false
	}
	in.Permissions = perms
	return in, true
}

// validRegistrationEmail accepts one plain address such as name@example.com,
// the same rule as a secure form's email answer.
func validRegistrationEmail(s string) bool {
	a, err := mail.ParseAddress(s)
	return err == nil && a.Name == "" && a.Address == s && len(s) <= 254 && validFormText(s, 254, false) &&
		strings.IndexFunc(s, unicode.IsSpace) < 0 && strings.Count(s, "@") == 1 && strings.Contains(s[strings.IndexByte(s, '@'):], ".")
}

// validRegistrationInput refuses text that could read differently from what
// it is (control characters, bidirectional overrides, non-NFC text) and
// anything that would not fit its column. The name becomes the guest's label.
func validRegistrationInput(in GuestRegistrationInput) bool {
	return validGuestLabel(in.Name) && validFormText(in.Name, 128, false) && validRegistrationEmail(in.Email) &&
		len(in.Organization) <= 512 && validFormText(in.Organization, 128, false) && strings.TrimSpace(in.Organization) == in.Organization &&
		validFormText(in.Message, registrationMessageMax, true)
}

// registrationDetails is the digest events carry for what a person typed;
// freightctl_registration_details computes the same in PostgreSQL.
func registrationDetails(name, email, organization, message string) string {
	return secure.Digest([]byte("guest-registration-details.v1\n" + name + "\n" + email + "\n" + organization + "\n" + message))
}

const registrationFormColumns = `f.form_id::text,f.inviter_id::text,f.label,f.namespace_root,f.permissions,f.guest_seconds,f.created_at,f.expires_at,
 f.max_requests,f.requests,f.state,f.revision,f.operation,
 (SELECT count(*) FROM guest_registration_requests r WHERE (r.tenant_id,r.partner_id,r.form_id)=(f.tenant_id,f.partner_id,f.form_id) AND r.state='pending' AND r.expires_at>clock_timestamp())::int,
 freightctl_guest_covered(f.tenant_id,f.partner_id,f.inviter_id,f.namespace_root,f.permissions)
  AND EXISTS(SELECT 1 FROM credentials c WHERE (c.tenant_id,c.partner_id,c.actor_id,c.authority_revision)=(f.tenant_id,f.partner_id,f.inviter_id,f.authority_revision)
   AND c.revoked_at IS NULL AND (c.expires_at IS NULL OR c.expires_at>clock_timestamp() OR freightctl_links_until(c.tenant_id,c.partner_id,c.signed_in_at)>clock_timestamp())),
 clock_timestamp()`

func scanRegistrationForm(row pgx.Row) (*GuestRegistrationForm, error) {
	var f GuestRegistrationForm
	var live bool
	var now time.Time
	err := row.Scan(&f.ID, &f.InviterID, &f.Label, &f.Root, &f.Permissions, &f.GuestSeconds, &f.CreatedAt, &f.ExpiresAt, &f.MaxRequests, &f.Requests,
		&f.State, &f.Revision, &f.LastOperation, &f.Pending, &live, &now)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrRegistrationFormNotFound
	}
	if err != nil {
		return nil, err
	}
	f.CreatedAt, f.ExpiresAt = f.CreatedAt.UTC(), f.ExpiresAt.UTC()
	switch {
	case f.State == "closed":
		f.Status = "closed"
	case !f.ExpiresAt.After(now):
		f.Status = "expired"
	case f.Requests >= f.MaxRequests:
		f.Status = "full"
	case !live:
		f.Status = "unavailable"
	default:
		f.Status = "open"
	}
	return &f, nil
}

const registrationRequestColumns = `r.request_id::text,r.form_id::text,f.label,r.inviter_id::text,r.ordinal,r.name,r.email,r.organization,r.message,
 r.created_at,r.expires_at,r.state,r.decided_by::text,CASE WHEN r.state='pending' THEN NULL ELSE e.happened_at END,r.guest_id::text,r.invitation_id::text,
 r.revision,clock_timestamp()
 FROM guest_registration_requests r JOIN guest_registration_forms f ON (f.tenant_id,f.partner_id,f.form_id)=(r.tenant_id,r.partner_id,r.form_id)
 JOIN events e ON (e.tenant_id,e.partner_id,e.event_id)=(r.tenant_id,r.partner_id,r.changed_event_id)`

func scanRegistrationRequest(row pgx.Row) (*GuestRegistrationRequest, error) {
	var r GuestRegistrationRequest
	var now time.Time
	err := row.Scan(&r.ID, &r.FormID, &r.FormLabel, &r.InviterID, &r.Ordinal, &r.Name, &r.Email, &r.Organization, &r.Message,
		&r.CreatedAt, &r.ExpiresAt, &r.State, &r.DecidedBy, &r.DecidedAt, &r.GuestID, &r.InvitationID, &r.Revision, &now)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrRegistrationNotFound
	}
	if err != nil {
		return nil, err
	}
	r.CreatedAt, r.ExpiresAt = r.CreatedAt.UTC(), r.ExpiresAt.UTC()
	if r.DecidedAt != nil {
		at := r.DecidedAt.UTC()
		r.DecidedAt = &at
	}
	r.Status = r.State
	if r.State == "pending" && !r.ExpiresAt.After(now) {
		r.Status = "expired"
	}
	return &r, nil
}

func registrationFormPayload(f GuestRegistrationForm) map[string]any {
	return map[string]any{"form_id": f.ID, "inviter_id": f.InviterID, "label": f.Label, "namespace_root": f.Root, "permissions": f.Permissions,
		"guest_seconds": f.GuestSeconds, "expires_at": f.ExpiresAt, "max_requests": f.MaxRequests, "requests": f.Requests,
		"operation": f.LastOperation, "state": f.State, "revision": f.Revision}
}

func registrationRequestPayload(r GuestRegistrationRequest, operation string) map[string]any {
	return map[string]any{"request_id": r.ID, "form_id": r.FormID, "ordinal": r.Ordinal,
		"details_sha256": registrationDetails(r.Name, r.Email, r.Organization, r.Message), "expires_at": r.ExpiresAt,
		"operation": operation, "state": r.State, "revision": r.Revision, "guest_id": r.GuestID, "invitation_id": r.InvitationID}
}

// visibleRegistrationForm reads a form the caller published, or any form for
// an account manager.
func (t *Transaction) visibleRegistrationForm(ctx context.Context, id string, lock bool) (*GuestRegistrationForm, error) {
	if !ValidID(id) {
		return nil, ErrRegistrationFormNotFound
	}
	q := `SELECT ` + registrationFormColumns + ` FROM guest_registration_forms f WHERE f.form_id=$1 AND (f.inviter_id=$2 OR $3)`
	if lock {
		q += ` FOR UPDATE OF f`
	}
	return scanRegistrationForm(t.Tx.QueryRow(ctx, q, strings.ToLower(id), t.Actor, t.accountManager()))
}

// visibleRegistrationRequest reads a request to one of the caller's forms, or
// any request for an account manager.
func (t *Transaction) visibleRegistrationRequest(ctx context.Context, id string, lock bool) (*GuestRegistrationRequest, error) {
	if !ValidID(id) {
		return nil, ErrRegistrationNotFound
	}
	q := `SELECT ` + registrationRequestColumns + ` WHERE r.request_id=$1 AND (r.inviter_id=$2 OR $3)`
	if lock {
		q += ` FOR UPDATE OF r`
	}
	return scanRegistrationRequest(t.Tx.QueryRow(ctx, q, strings.ToLower(id), t.Actor, t.accountManager()))
}

func (t *Transaction) registrationBegin(ctx context.Context, key string) error {
	if !ValidBrowserOperationKey(key) {
		return ErrRegistrationInput
	}
	return t.guestBegin(ctx, key)
}

// coveredDelegation proves the caller's own delegation is active, allows a
// guest lifetime of seconds, and covers root with perms, and that root is an
// existing folder.
func (t *Transaction) coveredDelegation(ctx context.Context, root string, perms []string, seconds int64) (*GuestDelegation, error) {
	d, err := scanDelegation(t.Tx.QueryRow(ctx, `SELECT `+delegationColumns+` FROM guest_delegations WHERE inviter_id=$1 FOR SHARE`, t.Actor))
	if err != nil {
		return nil, err
	}
	if d.State != "active" || seconds > int64(d.MaxDays)*24*60*60 {
		return nil, ErrGuestDelegation
	}
	var covered bool
	if err = t.Tx.QueryRow(ctx, `SELECT freightctl_guest_covered($1,$2,$3,$4,$5)`, t.Scope.Tenant, t.Scope.Partner, t.Actor, root, perms).Scan(&covered); err != nil {
		return nil, err
	}
	if !covered {
		return nil, ErrGuestDelegation
	}
	if root != "/" {
		var exists bool
		if err = t.Tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM namespace_entries WHERE path=$1 AND kind='dir' AND NOT deleted)`, root).Scan(&exists); err != nil {
			return nil, err
		}
		if !exists {
			return nil, ErrNotFound
		}
	}
	return d, nil
}

// PublishGuestRegistrationForm opens a sign-up form inside the caller's
// delegation. The link secret is returned once.
func (s *Store) PublishGuestRegistrationForm(ctx context.Context, scope Scope, key string, in GuestRegistrationFormInput) (*GuestRegistrationFormIssue, error) {
	in, ok := normalizeRegistrationForm(in)
	if !ok {
		return nil, ErrRegistrationInput
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	t, err := s.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	if err = t.registrationBegin(ctx, key); err != nil {
		return nil, err
	}
	b, _ := json.Marshal(in)
	meaning := secure.Digest(append([]byte("guest-registration-publish.v1\x00"), b...))
	var prior GuestRegistrationFormIssue
	if replayed, err := t.guestReplay(ctx, key, meaning, &prior); err != nil || replayed {
		if err != nil {
			return nil, err
		}
		f, err := t.visibleRegistrationForm(ctx, prior.Form.ID, false)
		if err != nil {
			return nil, err
		}
		return &GuestRegistrationFormIssue{Form: *f, Replayed: true}, t.Tx.Commit(ctx)
	}
	if _, err = t.coveredDelegation(ctx, in.Root, in.Permissions, in.GuestSeconds); err != nil {
		return nil, err
	}
	var open int
	if err = t.Tx.QueryRow(ctx, `SELECT count(*) FROM guest_registration_forms WHERE inviter_id=$1 AND state='open' AND expires_at>clock_timestamp()`, t.Actor).Scan(&open); err != nil {
		return nil, err
	}
	if open >= RegistrationMaxOpenForms {
		return nil, ErrRegistrationFormLimit
	}
	secret, digest, err := secure.NewLinkSecret()
	if err != nil {
		return nil, err
	}
	defer secret.Close()
	now, err := t.DatabaseTime(ctx)
	if err != nil {
		return nil, err
	}
	now = now.UTC().Truncate(time.Microsecond)
	f := GuestRegistrationForm{ID: secure.NewID(), InviterID: t.Actor, Label: in.Label, Root: in.Root, Permissions: in.Permissions, GuestSeconds: in.GuestSeconds,
		CreatedAt: now, ExpiresAt: now.Add(time.Duration(in.ExpiresInSeconds) * time.Second), MaxRequests: in.MaxRequests, State: "open", Status: "open",
		Revision: 1, LastOperation: "publish"}
	event, err := t.Append(ctx, "GuestRegistrationFormChanged", f.ID, registrationFormPayload(f))
	if err != nil {
		return nil, err
	}
	if _, err = t.Tx.Exec(ctx, `INSERT INTO guest_registration_forms(tenant_id,partner_id,form_id,inviter_id,authority_revision,label,namespace_root,permissions,guest_seconds,secret_hash,created_at,expires_at,max_requests,requests,state,operation,revision,changed_event_id)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,0,'open','publish',1,$14)`,
		t.Scope.Tenant, t.Scope.Partner, f.ID, t.Actor, t.AuthorityRevision, f.Label, f.Root, f.Permissions, f.GuestSeconds, digest, f.CreatedAt, f.ExpiresAt, f.MaxRequests, event); err != nil {
		return nil, err
	}
	if err = t.guestReceipt(ctx, key, meaning, f.ID, event, GuestRegistrationFormIssue{Form: GuestRegistrationForm{ID: f.ID}}); err != nil {
		return nil, err
	}
	if err = t.Tx.Commit(ctx); err != nil {
		return nil, err
	}
	return &GuestRegistrationFormIssue{Form: f, Secret: string(secret.Bytes)}, nil
}

// CloseGuestRegistrationForm stops a form taking requests. Requests it already
// took stay pending until they are decided or expire.
func (s *Store) CloseGuestRegistrationForm(ctx context.Context, scope Scope, key, id string) (*GuestRegistrationFormResult, error) {
	if !ValidID(id) {
		return nil, ErrRegistrationFormNotFound
	}
	id = strings.ToLower(id)
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	t, err := s.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	if err = t.registrationBegin(ctx, key); err != nil {
		return nil, err
	}
	meaning := secure.Digest([]byte("guest-registration-close.v1\x00" + id))
	var prior GuestRegistrationFormResult
	if replayed, err := t.guestReplay(ctx, key, meaning, &prior); err != nil || replayed {
		if err != nil {
			return nil, err
		}
		f, err := t.visibleRegistrationForm(ctx, id, false)
		if err != nil {
			return nil, err
		}
		return &GuestRegistrationFormResult{Form: *f, Replayed: true}, t.Tx.Commit(ctx)
	}
	f, err := t.visibleRegistrationForm(ctx, id, true)
	if err != nil {
		return nil, err
	}
	if f.State != "open" {
		return nil, ErrRegistrationFormClosed
	}
	f.State, f.Status, f.LastOperation, f.Revision = "closed", "closed", "close", f.Revision+1
	event, err := t.Append(ctx, "GuestRegistrationFormChanged", f.ID, registrationFormPayload(*f))
	if err != nil {
		return nil, err
	}
	if _, err = t.Tx.Exec(ctx, `UPDATE guest_registration_forms SET state='closed',operation='close',revision=$2,changed_event_id=$3 WHERE form_id=$1`, f.ID, f.Revision, event); err != nil {
		return nil, err
	}
	if err = t.guestReceipt(ctx, key, meaning, f.ID, event, GuestRegistrationFormResult{Form: GuestRegistrationForm{ID: f.ID}}); err != nil {
		return nil, err
	}
	return &GuestRegistrationFormResult{Form: *f}, t.Tx.Commit(ctx)
}

// GuestRegistrations lists the forms and requests the caller may manage: its
// own, or every one for an account manager. Undecided, unexpired requests
// come first.
func (s *Store) GuestRegistrations(ctx context.Context, scope Scope) (*GuestRegistrationOverview, error) {
	t, err := s.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	out := &GuestRegistrationOverview{Manager: t.accountManager(), Forms: []GuestRegistrationForm{}, Requests: []GuestRegistrationRequest{}}
	if err = t.Tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM guest_delegations WHERE inviter_id=$1 AND state='active')`, t.Actor).Scan(&out.Inviter); err != nil {
		return nil, err
	}
	rows, err := t.Tx.Query(ctx, `SELECT `+registrationFormColumns+` FROM guest_registration_forms f WHERE f.inviter_id=$1 OR $2 ORDER BY f.created_at DESC,f.form_id LIMIT $3`,
		t.Actor, out.Manager, registrationFormListLimit)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		f, err := scanRegistrationForm(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		out.Forms = append(out.Forms, *f)
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		return nil, err
	}
	rows, err = t.Tx.Query(ctx, `SELECT `+registrationRequestColumns+` WHERE r.inviter_id=$1 OR $2
		ORDER BY (r.state='pending' AND r.expires_at>clock_timestamp()) DESC,r.created_at DESC,r.request_id LIMIT $3`, t.Actor, out.Manager, registrationListLimit)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		r, err := scanRegistrationRequest(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		out.Requests = append(out.Requests, *r)
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		return nil, err
	}
	return out, t.Tx.Commit(ctx)
}

// ApproveGuestRegistration invites the person who asked as an ordinary guest
// of the caller, in the form's folder with its permissions and lifetime. The
// invitation's link secret is the request's claim, which the person already
// holds; the passcode is returned once for the caller to send another way.
func (s *Store) ApproveGuestRegistration(ctx context.Context, scope Scope, key, id string, in GuestRegistrationApproveInput) (*GuestRegistrationApproval, error) {
	if in.MailPasscode {
		return nil, ErrRegistrationInput
	}
	return s.approveGuestRegistration(ctx, scope, key, id, in, "", nil)
}

// ApproveMailedGuestRegistration approves a request and records a "sending"
// email of its passcode to the address the person gave, in the same
// transaction. allowed decides whether this server may email that address
// (ErrRegistrationMailRecipient, approving nothing, if not). The invitation
// cannot be redeemed until SettleGuestInvitationMail records the relay's
// acceptance. domain names the mail system in the Message-ID.
func (s *Store) ApproveMailedGuestRegistration(ctx context.Context, scope Scope, key, id string, in GuestRegistrationApproveInput, domain string, allowed func(string) bool) (*GuestRegistrationApproval, error) {
	if !in.MailPasscode || allowed == nil || !ValidMailAddress("links@"+domain) {
		return nil, ErrRegistrationInput
	}
	return s.approveGuestRegistration(ctx, scope, key, id, in, domain, allowed)
}

func (s *Store) approveGuestRegistration(ctx context.Context, scope Scope, key, id string, in GuestRegistrationApproveInput, domain string, allowed func(string) bool) (*GuestRegistrationApproval, error) {
	if !ValidID(id) || !validInvitationSeconds(in.InvitationSeconds) {
		return nil, ErrRegistrationInput
	}
	id = strings.ToLower(id)
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	t, err := s.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	if err = t.registrationBegin(ctx, key); err != nil {
		return nil, err
	}
	b, _ := json.Marshal(in)
	meaning := secure.Digest(append([]byte("guest-registration-approve.v1\x00"+id+"\x00"), b...))
	var prior GuestRegistrationApproval
	if replayed, err := t.guestReplay(ctx, key, meaning, &prior); err != nil || replayed {
		if err != nil {
			return nil, err
		}
		r, err := t.visibleRegistrationRequest(ctx, id, false)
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
		return &GuestRegistrationApproval{Request: *r, Guest: *g, Invitation: prior.Invitation, Replayed: true}, t.Tx.Commit(ctx)
	}
	r, err := t.visibleRegistrationRequest(ctx, id, true)
	if err != nil {
		return nil, err
	}
	if r.InviterID != t.Actor {
		return nil, ErrRegistrationNotInviter
	}
	switch r.Status {
	case "expired":
		return nil, ErrRegistrationExpired
	case "approved", "declined":
		return nil, ErrRegistrationDecided
	}
	mailTo := ""
	if in.MailPasscode {
		if !allowed(r.Email) {
			return nil, ErrRegistrationMailRecipient
		}
		mailTo = r.Email
	}
	var f GuestRegistrationForm
	var claim string
	if err = t.Tx.QueryRow(ctx, `SELECT f.namespace_root,f.permissions,f.guest_seconds,r.claim_hash FROM guest_registration_forms f
		JOIN guest_registration_requests r ON (r.tenant_id,r.partner_id,r.form_id)=(f.tenant_id,f.partner_id,f.form_id) WHERE r.request_id=$1 FOR SHARE OF f`, id).
		Scan(&f.Root, &f.Permissions, &f.GuestSeconds, &claim); err != nil {
		return nil, err
	}
	if in.InvitationSeconds > f.GuestSeconds {
		return nil, ErrRegistrationInput
	}
	d, err := t.coveredDelegation(ctx, f.Root, f.Permissions, f.GuestSeconds)
	if err != nil {
		return nil, err
	}
	if d.OpenGuests >= d.MaxGuests {
		return nil, ErrGuestLimit
	}
	now, err := t.DatabaseTime(ctx)
	if err != nil {
		return nil, err
	}
	now = now.UTC().Truncate(time.Microsecond)
	g := &Guest{ID: secure.NewID(), InviterID: t.Actor, Label: r.Name, Root: f.Root, Permissions: f.Permissions, CreatedAt: now,
		ExpiresAt: now.Add(time.Duration(f.GuestSeconds) * time.Second), State: "invited", Status: "invited", Revision: 1, LastOperation: "invite"}
	guestEvent, err := t.Append(ctx, "GuestAccountChanged", g.ID, guestPayload(*g))
	if err != nil {
		return nil, err
	}
	if _, err = t.Tx.Exec(ctx, `INSERT INTO guest_accounts(tenant_id,partner_id,guest_id,inviter_id,label,namespace_root,permissions,created_at,expires_at,state,operation,revision,changed_event_id) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,'invited','invite',1,$10)`,
		t.Scope.Tenant, t.Scope.Partner, g.ID, t.Actor, g.Label, g.Root, g.Permissions, g.CreatedAt, g.ExpiresAt, guestEvent); err != nil {
		return nil, err
	}
	issue, _, err := t.issueInvitationWith(ctx, g, in.InvitationSeconds, claim, mailTo, domain)
	if err != nil {
		return nil, err
	}
	g.Invitations = []GuestInvitation{issue.Invitation}
	actor := t.Actor
	r.State, r.Revision, r.DecidedBy, r.GuestID, r.InvitationID = "approved", r.Revision+1, &actor, &g.ID, &issue.Invitation.ID
	event, err := t.Append(ctx, "GuestRegistrationRequestChanged", r.ID, registrationRequestPayload(*r, "approve"))
	if err != nil {
		return nil, err
	}
	if _, err = t.Tx.Exec(ctx, `UPDATE guest_registration_requests SET state='approved',operation='approve',decided_by=$2,guest_id=$3,invitation_id=$4,revision=$5,changed_event_id=$6 WHERE request_id=$1`,
		r.ID, actor, g.ID, issue.Invitation.ID, r.Revision, event); err != nil {
		return nil, err
	}
	if err = t.guestReceipt(ctx, key, meaning, r.ID, event, GuestRegistrationApproval{Request: GuestRegistrationRequest{ID: r.ID}, Guest: Guest{ID: g.ID}, Invitation: issue.Invitation}); err != nil {
		return nil, err
	}
	decided, err := t.visibleRegistrationRequest(ctx, id, false)
	if err != nil {
		return nil, err
	}
	if err = t.Tx.Commit(ctx); err != nil {
		return nil, err
	}
	return &GuestRegistrationApproval{Request: *decided, Guest: *g, Invitation: issue.Invitation, Passcode: issue.Passcode, notification: issue.notification}, nil
}

// DeclineGuestRegistration ends a request without granting anything. The
// form's inviter or an account manager may decline, also after it expired.
func (s *Store) DeclineGuestRegistration(ctx context.Context, scope Scope, key, id string) (*GuestRegistrationRequestResult, error) {
	if !ValidID(id) {
		return nil, ErrRegistrationNotFound
	}
	id = strings.ToLower(id)
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	t, err := s.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	if err = t.registrationBegin(ctx, key); err != nil {
		return nil, err
	}
	meaning := secure.Digest([]byte("guest-registration-decline.v1\x00" + id))
	var prior GuestRegistrationRequestResult
	if replayed, err := t.guestReplay(ctx, key, meaning, &prior); err != nil || replayed {
		if err != nil {
			return nil, err
		}
		r, err := t.visibleRegistrationRequest(ctx, id, false)
		if err != nil {
			return nil, err
		}
		return &GuestRegistrationRequestResult{Request: *r, Replayed: true}, t.Tx.Commit(ctx)
	}
	r, err := t.visibleRegistrationRequest(ctx, id, true)
	if err != nil {
		return nil, err
	}
	if r.State != "pending" {
		return nil, ErrRegistrationDecided
	}
	actor := t.Actor
	r.State, r.Revision, r.DecidedBy = "declined", r.Revision+1, &actor
	event, err := t.Append(ctx, "GuestRegistrationRequestChanged", r.ID, registrationRequestPayload(*r, "decline"))
	if err != nil {
		return nil, err
	}
	if _, err = t.Tx.Exec(ctx, `UPDATE guest_registration_requests SET state='declined',operation='decline',decided_by=$2,revision=$3,changed_event_id=$4 WHERE request_id=$1`,
		r.ID, actor, r.Revision, event); err != nil {
		return nil, err
	}
	if err = t.guestReceipt(ctx, key, meaning, r.ID, event, GuestRegistrationRequestResult{Request: GuestRegistrationRequest{ID: r.ID}}); err != nil {
		return nil, err
	}
	decided, err := t.visibleRegistrationRequest(ctx, id, false)
	if err != nil {
		return nil, err
	}
	return &GuestRegistrationRequestResult{Request: *decided}, t.Tx.Commit(ctx)
}

// GuestRegistrationScope turns a presented form link into its inviter's
// scope: the inviter's current credential, which must still carry the
// authority revision recorded when the form was published. Begin then
// proves that credential authenticates, or the form is unavailable.
func (s *Store) GuestRegistrationScope(ctx context.Context, tenant, partner, id, secretDigest string) (Scope, error) {
	if !ValidID(tenant) || !ValidID(partner) || !ValidID(id) || len(secretDigest) != 64 {
		return Scope{}, ErrRegistrationFormNotFound
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	scope := Scope{Tenant: tenant, Partner: partner, ShareSecretHash: secretDigest}
	tx, err := s.scopedTransaction(ctx, scope, pgx.TxOptions{AccessMode: pgx.ReadOnly})
	if err != nil {
		return Scope{}, err
	}
	defer tx.Rollback(ctx)
	var token, inviter *string
	err = tx.QueryRow(ctx, `SELECT f.authority_revision,c.token_hash,c.actor_id::text FROM guest_registration_forms f
		LEFT JOIN credentials c ON (c.tenant_id,c.partner_id,c.actor_id,c.authority_revision)=(f.tenant_id,f.partner_id,f.inviter_id,f.authority_revision)
		WHERE f.form_id=$1 AND f.secret_hash=$2`, strings.ToLower(id), secretDigest).Scan(&scope.AuthorityRevision, &token, &inviter)
	if errors.Is(err, pgx.ErrNoRows) {
		return Scope{}, ErrRegistrationFormNotFound
	}
	if err != nil {
		return Scope{}, err
	}
	if token == nil {
		return Scope{}, ErrRegistrationUnavailable
	}
	scope.TokenHash, scope.Creator = *token, *inviter
	return scope, tx.Commit(ctx)
}

// publicRegistrationForm reads the form a link names, for its holder, under
// the inviter's scope GuestRegistrationScope made. The link's own digest must
// still name it.
func (t *Transaction) publicRegistrationForm(ctx context.Context, id string, lock bool) (*GuestRegistrationForm, error) {
	if !ValidID(id) || t.Scope.ShareSecretHash == "" {
		return nil, ErrRegistrationFormNotFound
	}
	q := `SELECT ` + registrationFormColumns + ` FROM guest_registration_forms f WHERE f.form_id=$1 AND f.inviter_id=$2 AND f.secret_hash=$3`
	if lock {
		q += ` FOR UPDATE OF f`
	}
	return scanRegistrationForm(t.Tx.QueryRow(ctx, q, strings.ToLower(id), t.Actor, t.Scope.ShareSecretHash))
}

func openRegistrationStatus(f *GuestRegistrationForm) error {
	switch f.Status {
	case "closed", "expired":
		return ErrRegistrationFormClosed
	case "full":
		return ErrRegistrationFormFull
	case "unavailable":
		return ErrRegistrationUnavailable
	}
	return nil
}

// PublicGuestRegistrationForm shows an open form to its link holder.
func (t *Transaction) PublicGuestRegistrationForm(ctx context.Context, id string) (*PublicGuestRegistrationForm, error) {
	f, err := t.publicRegistrationForm(ctx, id, false)
	if err != nil {
		return nil, err
	}
	if err = openRegistrationStatus(f); err != nil {
		return nil, err
	}
	bits, err := t.signupProofBits(ctx, f.ID)
	if err != nil {
		return nil, err
	}
	return &PublicGuestRegistrationForm{ID: f.ID, Label: f.Label, Permissions: f.Permissions, GuestSeconds: f.GuestSeconds, ExpiresAt: f.ExpiresAt, ProofBits: bits}, nil
}

func registrationRequestHash(form, key string) string {
	return secure.Digest([]byte("guest-registration-request.v1\x00" + form + "\x00" + key))
}

// SubmitGuestRegistration records one request through an open form and
// counts it against the form in the same event. The claim is returned once
// in a protected buffer the caller must close after showing it. The same key
// with the same details returns the original request without its claim
// (which is not stored); with different details it is a conflict.
// proofBits is how many leading zero bits the request's proof of work has;
// a new request needs at least the form's current difficulty
// (SignupProofBits), while a replay of an accepted request is never
// refused for it.
func (t *Transaction) SubmitGuestRegistration(ctx context.Context, formID, key string, in GuestRegistrationInput, proofBits int) (*GuestRegistrationReceipt, *secure.Secret, error) {
	if !ValidBrowserOperationKey(key) || !validRegistrationInput(in) {
		return nil, nil, ErrRegistrationInput
	}
	f, err := t.publicRegistrationForm(ctx, formID, true)
	if err != nil {
		return nil, nil, err
	}
	request := registrationRequestHash(f.ID, key)
	var prior GuestRegistrationRequest
	err = t.Tx.QueryRow(ctx, `SELECT request_id::text,created_at,expires_at,name,email,organization,message FROM guest_registration_requests WHERE form_id=$1 AND request_hash=$2`, f.ID, request).
		Scan(&prior.ID, &prior.CreatedAt, &prior.ExpiresAt, &prior.Name, &prior.Email, &prior.Organization, &prior.Message)
	if err == nil {
		if registrationDetails(prior.Name, prior.Email, prior.Organization, prior.Message) != registrationDetails(in.Name, in.Email, in.Organization, in.Message) {
			return nil, nil, ErrConflict
		}
		return &GuestRegistrationReceipt{RequestID: prior.ID, FormID: f.ID, CreatedAt: prior.CreatedAt.UTC(), ExpiresAt: prior.ExpiresAt.UTC(), Replayed: true}, nil, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return nil, nil, err
	}
	if err = openRegistrationStatus(f); err != nil {
		return nil, nil, err
	}
	required, err := t.signupProofBits(ctx, f.ID)
	if err != nil {
		return nil, nil, err
	}
	if proofBits < required {
		return nil, nil, ErrRegistrationProofWeak
	}
	now, err := t.DatabaseTime(ctx)
	if err != nil {
		return nil, nil, err
	}
	now = now.UTC().Truncate(time.Microsecond)
	claim, claimDigest, err := secure.NewLinkSecret()
	if err != nil {
		return nil, nil, err
	}
	ok := false
	defer func() {
		if !ok {
			claim.Close()
		}
	}()
	r := GuestRegistrationRequest{ID: secure.NewID(), FormID: f.ID, InviterID: t.Actor, Ordinal: f.Requests + 1, Name: in.Name, Email: in.Email,
		Organization: in.Organization, Message: in.Message, CreatedAt: now, ExpiresAt: now.Add(RegistrationRequestLifetime), State: "pending", Revision: 1}
	event, err := t.Append(ctx, "GuestRegistrationRequestChanged", r.ID, registrationRequestPayload(r, "submit"))
	if err != nil {
		return nil, nil, err
	}
	if _, err = t.Tx.Exec(ctx, `UPDATE guest_registration_forms SET requests=$2,operation='request',revision=$3,changed_event_id=$4 WHERE form_id=$1`,
		f.ID, r.Ordinal, f.Revision+1, event); err != nil {
		return nil, nil, err
	}
	if _, err = t.Tx.Exec(ctx, `INSERT INTO guest_registration_requests(tenant_id,partner_id,request_id,form_id,inviter_id,ordinal,request_hash,name,email,organization,message,claim_hash,created_at,expires_at,state,operation,revision,changed_event_id)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,'pending','submit',1,$15)`,
		t.Scope.Tenant, t.Scope.Partner, r.ID, f.ID, t.Actor, r.Ordinal, request, r.Name, r.Email, r.Organization, r.Message, claimDigest, r.CreatedAt, r.ExpiresAt, event); err != nil {
		return nil, nil, err
	}
	ok = true
	return &GuestRegistrationReceipt{RequestID: r.ID, FormID: f.ID, CreatedAt: r.CreatedAt, ExpiresAt: r.ExpiresAt}, claim, nil
}

// GuestRegistrationStatus shows a claim's holder what happened to their
// request, and once it is approved, the invitation their claim now opens.
// The claim's digest is the only authority; nothing else is revealed.
func (s *Store) GuestRegistrationStatus(ctx context.Context, tenant, partner, id, claimDigest string) (*GuestRegistrationStatus, error) {
	if !ValidID(tenant) || !ValidID(partner) || !ValidID(id) || len(claimDigest) != 64 {
		return nil, ErrRegistrationNotFound
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	tx, err := s.scopedTransaction(ctx, Scope{Tenant: tenant, Partner: partner, ShareSecretHash: claimDigest}, pgx.TxOptions{AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	var out GuestRegistrationStatus
	var invitation, invitationState *string
	var invitationExpires *time.Time
	var now time.Time
	err = tx.QueryRow(ctx, `SELECT r.request_id::text,r.state,r.created_at,r.expires_at,r.invitation_id::text,i.state,i.expires_at,clock_timestamp()
		FROM guest_registration_requests r LEFT JOIN guest_invitations i ON (i.tenant_id,i.partner_id,i.invitation_id,i.secret_hash)=(r.tenant_id,r.partner_id,r.invitation_id,r.claim_hash)
		WHERE r.request_id=$1 AND r.claim_hash=$2`, strings.ToLower(id), claimDigest).
		Scan(&out.RequestID, &out.State, &out.CreatedAt, &out.ExpiresAt, &invitation, &invitationState, &invitationExpires, &now)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrRegistrationNotFound
	}
	if err != nil {
		return nil, err
	}
	out.CreatedAt, out.ExpiresAt = out.CreatedAt.UTC(), out.ExpiresAt.UTC()
	out.Status = out.State
	if out.State == "pending" && !out.ExpiresAt.After(now) {
		out.Status = "expired"
	}
	if invitation != nil && invitationState != nil && invitationExpires != nil {
		i := GuestRegistrationInvitation{ID: *invitation, Status: *invitationState, ExpiresAt: invitationExpires.UTC()}
		if i.Status == "pending" && !i.ExpiresAt.After(now) {
			i.Status = "expired"
		}
		out.Invitation = &i
	}
	return &out, tx.Commit(ctx)
}

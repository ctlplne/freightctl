package store

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/jackc/pgx/v5"
)

// Local multi-factor authentication. The account credential stays the first
// factor; once MFA is active, a browser sign-in also needs a fresh six-digit
// TOTP code or one single-use recovery code, and PostgreSQL refuses the
// session row without that proof (088_account_mfa.sql). API and CLI calls
// that present the credential directly are unchanged: MFA guards interactive
// sign-in, so the credential must still be kept like a password.

var (
	ErrMFAInput       = errors.New("invalid multi-factor command")
	ErrMFARequired    = errors.New("this account needs a multi-factor code to sign in")
	ErrMFAInvalid     = errors.New("multi-factor code not accepted")
	ErrMFALocked      = errors.New("multi-factor sign-in is locked after repeated failures")
	ErrMFAUnavailable = errors.New("multi-factor key is not configured or does not match this enrollment")
	ErrMFAState       = errors.New("multi-factor state does not allow this change")
)

const (
	MFAMaxFailures = 5
	MFALockout     = 15 * time.Minute
)

// MFAProof is what a sign-in presents besides the credential: the typed code
// and the deployment key that opens the sealed seed.
type MFAProof struct {
	Code string
	Key  *secure.MFAKey
	// Passkey, instead of Code, is a passkey's sign-in answer, checked as
	// the relying party Origin.
	Passkey *PasskeyAssertion
	Origin  PasskeyOrigin
}

type MFAStatus struct {
	AccountID              string     `json:"account_id"`
	State                  string     `json:"state"`
	Revision               int64      `json:"revision"`
	EnrollmentID           string     `json:"enrollment_id,omitempty"`
	RecoveryCodesRemaining int        `json:"recovery_codes_remaining"`
	Failures               int        `json:"failures"`
	LockedUntil            *time.Time `json:"locked_until,omitempty"`
	LastOperation          string     `json:"last_operation,omitempty"`
	ChangedBy              string     `json:"changed_by,omitempty"`
	// KeyID names the deployment key the seed is sealed with (a keyed hash,
	// never the key), so a rotation's progress is visible per account.
	KeyID string `json:"key_id,omitempty"`
}

// MFAEnrollment is shown once to the person enrolling: the base32 secret (or
// the otpauth link an authenticator app scans) and ten recovery codes. Only
// the sealed seed and the codes' digests are stored.
type MFAEnrollment struct {
	Status        MFAStatus `json:"status"`
	Secret        string    `json:"secret"`
	URI           string    `json:"otpauth_uri"`
	RecoveryCodes []string  `json:"recovery_codes"`
	Replayed      bool      `json:"replayed"`
}

type MFAResult struct {
	Status          MFAStatus `json:"status"`
	RevokedSessions int       `json:"revoked_sessions"`
	Replayed        bool      `json:"replayed"`
}

type mfaRow struct {
	Enrollment  string
	State       string
	Revision    int64
	Operation   string
	KeyID       *string
	Sealed      []byte
	Recovery    []string
	LastStep    int64
	Failures    int
	LockedUntil *time.Time
	ChangedBy   string
	Event       string
}

func (r *mfaRow) status(account string) MFAStatus {
	if r == nil {
		return MFAStatus{AccountID: account, State: "none"}
	}
	s := MFAStatus{AccountID: account, State: r.State, Revision: r.Revision, RecoveryCodesRemaining: len(r.Recovery), Failures: r.Failures, LockedUntil: r.LockedUntil, LastOperation: r.Operation, ChangedBy: r.ChangedBy}
	if r.State != "disabled" {
		s.EnrollmentID = r.Enrollment
	}
	if r.KeyID != nil {
		s.KeyID = *r.KeyID
	}
	return s
}

func (t *Transaction) mfaRow(ctx context.Context, account string, lock bool) (*mfaRow, error) {
	q := `SELECT enrollment_id::text,state,revision,operation,key_id,sealed_seed,recovery_digests,last_step,failures,locked_until,changed_by::text,changed_event_id::text FROM account_mfa WHERE actor_id=$1`
	if lock {
		q += ` FOR UPDATE`
	}
	r := &mfaRow{}
	err := t.Tx.QueryRow(ctx, q, account).Scan(&r.Enrollment, &r.State, &r.Revision, &r.Operation, &r.KeyID, &r.Sealed, &r.Recovery, &r.LastStep, &r.Failures, &r.LockedUntil, &r.ChangedBy, &r.Event)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if r.LockedUntil != nil {
		u := r.LockedUntil.UTC()
		r.LockedUntil = &u
	}
	return r, nil
}

// saveMFA appends the exact AccountMFAChanged event and writes the row the
// database guard compares it with.
func (t *Transaction) saveMFA(ctx context.Context, account string, old, next *mfaRow) (string, error) {
	next.Revision = 1
	if old != nil {
		next.Revision = old.Revision + 1
	}
	next.ChangedBy = t.Actor
	if next.Recovery == nil {
		next.Recovery = []string{}
	}
	var sealed *string
	if next.Sealed != nil {
		d := secure.Digest(next.Sealed)
		sealed = &d
	}
	event, err := t.Append(ctx, "AccountMFAChanged", account, map[string]any{
		"actor_id": account, "changed_by": t.Actor, "enrollment_id": next.Enrollment, "state": next.State, "operation": next.Operation,
		"revision": next.Revision, "key_id": next.KeyID, "sealed_seed_sha256": sealed, "recovery_digests": next.Recovery,
		"last_step": next.LastStep, "failures": next.Failures, "locked_until": next.LockedUntil,
	})
	if err != nil {
		return "", err
	}
	next.Event = event
	if old == nil {
		_, err = t.Tx.Exec(ctx, `INSERT INTO account_mfa(tenant_id,partner_id,actor_id,enrollment_id,state,revision,operation,key_id,sealed_seed,recovery_digests,last_step,failures,locked_until,changed_by,changed_event_id) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)`,
			t.Scope.Tenant, t.Scope.Partner, account, next.Enrollment, next.State, next.Revision, next.Operation, next.KeyID, next.Sealed, next.Recovery, next.LastStep, next.Failures, next.LockedUntil, t.Actor, event)
	} else {
		_, err = t.Tx.Exec(ctx, `UPDATE account_mfa SET enrollment_id=$2,state=$3,revision=$4,operation=$5,key_id=$6,sealed_seed=$7,recovery_digests=$8,last_step=$9,failures=$10,locked_until=$11,changed_by=$12,changed_event_id=$13 WHERE actor_id=$1`,
			account, next.Enrollment, next.State, next.Revision, next.Operation, next.KeyID, next.Sealed, next.Recovery, next.LastStep, next.Failures, next.LockedUntil, t.Actor, event)
	}
	return event, err
}

// checkMFA verifies a typed code against the row. A matching TOTP code
// returns the row advanced to that step; a matching recovery code (when
// allowed) returns it with that one code spent. A wrong code returns the
// counted-failure row and ErrMFAInvalid; the caller records it and commits,
// so guessing is limited even though the request fails.
func (t *Transaction) checkMFA(key *secure.MFAKey, account string, r *mfaRow, code string, now time.Time, recovery bool) (*mfaRow, error) {
	if r.KeyID == nil || key.For(*r.KeyID) == nil {
		return nil, ErrMFAUnavailable
	}
	key = key.For(*r.KeyID)
	if r.LockedUntil != nil && now.Before(*r.LockedUntil) {
		return nil, ErrMFALocked
	}
	if len(code) > 32 {
		return nil, ErrMFAInput
	}
	seed, err := key.OpenMFASeed(r.Sealed, secure.MFASeedAAD(t.Scope.Tenant, t.Scope.Partner, account, r.Enrollment))
	if err != nil {
		return nil, ErrMFAUnavailable
	}
	defer seed.Close()
	next := *r
	next.Recovery = slices.Clone(r.Recovery)
	next.LockedUntil = nil
	if step, ok := secure.VerifyTOTP(seed.Bytes, code, now, r.LastStep); ok {
		next.LastStep, next.Failures, next.Operation = step, 0, "verify"
		return &next, nil
	}
	if digest, ok := secure.MFARecoveryDigest(code); ok && recovery {
		if i := slices.Index(r.Recovery, digest); i >= 0 {
			next.Recovery = slices.Delete(next.Recovery, i, i+1)
			next.Failures, next.Operation = 0, "recover"
			return &next, nil
		}
	}
	next.Operation = "fail"
	next.Failures = r.Failures + 1
	if r.Failures >= MFAMaxFailures {
		next.Failures = 1
	}
	if next.Failures == MFAMaxFailures {
		until := now.Add(MFALockout)
		next.LockedUntil = &until
	}
	return &next, ErrMFAInvalid
}

// recordMFAFailure commits a counted failure and returns ErrMFAInvalid.
func (t *Transaction) recordMFAFailure(ctx context.Context, account string, old, failed *mfaRow) error {
	if _, err := t.saveMFA(ctx, account, old, failed); err != nil {
		return err
	}
	if err := t.Tx.Commit(ctx); err != nil {
		return err
	}
	return ErrMFAInvalid
}

func (t *Transaction) mfaBegin(ctx context.Context, key string) error {
	if !ValidBrowserOperationKey(key) {
		return ErrMFAInput
	}
	// The same lock as browser-session admission, so a sign-in and an MFA
	// change for one account never interleave.
	_, err := t.Tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, t.Scope.Tenant+":"+t.Scope.Partner+":"+t.Actor+":browser-sessions")
	return err
}

func (t *Transaction) mfaReplay(ctx context.Context, key, meaning string, out any) (string, bool, error) {
	var prior, event string
	var result []byte
	err := t.Tx.QueryRow(ctx, `SELECT request_hash,event_id::text,result FROM account_mfa_commands WHERE actor_id=$1 AND request_key=$2`, t.Actor, key).Scan(&prior, &event, &result)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	if prior != meaning {
		return "", false, ErrConflict
	}
	if json.Unmarshal(result, out) != nil {
		return "", false, ErrIsolation
	}
	return event, true, nil
}

func (t *Transaction) mfaReceipt(ctx context.Context, key, meaning, account, event string, result any) error {
	b, err := json.Marshal(result)
	if err != nil {
		return err
	}
	_, err = t.Tx.Exec(ctx, `INSERT INTO account_mfa_commands(tenant_id,partner_id,actor_id,request_key,request_hash,account_id,event_id,result) VALUES($1,$2,$3,$4,$5,$6,$7,$8)`,
		t.Scope.Tenant, t.Scope.Partner, t.Actor, key, meaning, account, event, b)
	return err
}

// MFAStatusOf reports an account's MFA state: the caller's own (account
// empty or the caller), or any account's for a root admin with
// accounts_manage. It never returns the seed or recovery digests.
func (s *Store) MFAStatusOf(ctx context.Context, scope Scope, account string) (*MFAStatus, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	t, err := s.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	if account == "" {
		account = t.Actor
	}
	if !ValidID(account) {
		return nil, ErrMFAInput
	}
	if account != t.Actor {
		if err = t.requireRoot("admin", "accounts_manage"); err != nil {
			return nil, err
		}
		var exists bool
		if err = t.Tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM credentials WHERE actor_id=$1)`, account).Scan(&exists); err != nil {
			return nil, err
		}
		if !exists {
			return nil, ErrNotFound
		}
	}
	r, err := t.mfaRow(ctx, account, false)
	if err != nil {
		return nil, err
	}
	st := r.status(account)
	return &st, t.Tx.Commit(ctx)
}

// BeginMFAEnrollment draws a new sealed seed for the caller's own account and
// returns, once, what the person copies into an authenticator app plus ten
// recovery codes. MFA is not enforced until ConfirmMFAEnrollment proves the
// app produces matching codes. Retrying the same request key shows the same
// secret while that enrollment is still the pending one.
func (s *Store) BeginMFAEnrollment(ctx context.Context, scope Scope, key string, mfa *secure.MFAKey, issuer string) (*MFAEnrollment, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	t, err := s.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	if err = t.mfaBegin(ctx, key); err != nil {
		return nil, err
	}
	if mfa == nil {
		return nil, ErrMFAUnavailable
	}
	meaning := secure.Digest([]byte("mfa-enroll.v1"))
	var prior MFAResult
	event, replayed, err := t.mfaReplay(ctx, key, meaning, &prior)
	if err != nil {
		return nil, err
	}
	old, err := t.mfaRow(ctx, t.Actor, true)
	if err != nil {
		return nil, err
	}
	var label string
	if err = t.Tx.QueryRow(ctx, `SELECT account_label FROM credentials WHERE actor_id=$1`, t.Actor).Scan(&label); err != nil {
		return nil, err
	}
	if label == "" {
		label = t.Actor
	}
	present := func(r *mfaRow, replay bool) (*MFAEnrollment, error) {
		if r.KeyID == nil || mfa.For(*r.KeyID) == nil {
			return nil, ErrMFAUnavailable
		}
		seed, err := mfa.For(*r.KeyID).OpenMFASeed(r.Sealed, secure.MFASeedAAD(t.Scope.Tenant, t.Scope.Partner, t.Actor, r.Enrollment))
		if err != nil {
			return nil, ErrMFAUnavailable
		}
		defer seed.Close()
		text := secure.MFASecretText(seed.Bytes)
		defer text.Close()
		return &MFAEnrollment{Status: r.status(t.Actor), Secret: string(text.Bytes), URI: secure.MFAProvisioningURI(seed.Bytes, issuer, label), RecoveryCodes: secure.MFARecoveryCodes(seed.Bytes), Replayed: replay}, nil
	}
	if replayed {
		// Only the enrollment this key created can be shown again.
		if old == nil || old.Event != event || old.State != "pending" {
			return nil, ErrMFAState
		}
		out, err := present(old, true)
		if err != nil {
			return nil, err
		}
		return out, t.Tx.Commit(ctx)
	}
	if old != nil && old.State == "active" {
		return nil, ErrMFAState
	}
	if err = t.Reauthorize(ctx); err != nil {
		return nil, err
	}
	next := &mfaRow{Enrollment: secure.NewID(), State: "pending", Operation: "enroll"}
	id := mfa.ID()
	next.KeyID = &id
	if next.Sealed, err = mfa.NewMFASeed(secure.MFASeedAAD(t.Scope.Tenant, t.Scope.Partner, t.Actor, next.Enrollment)); err != nil {
		return nil, err
	}
	seed, err := mfa.OpenMFASeed(next.Sealed, secure.MFASeedAAD(t.Scope.Tenant, t.Scope.Partner, t.Actor, next.Enrollment))
	if err != nil {
		return nil, err
	}
	for _, code := range secure.MFARecoveryCodes(seed.Bytes) {
		d, _ := secure.MFARecoveryDigest(code)
		next.Recovery = append(next.Recovery, d)
	}
	seed.Close()
	if event, err = t.saveMFA(ctx, t.Actor, old, next); err != nil {
		return nil, err
	}
	out, err := present(next, false)
	if err != nil {
		return nil, err
	}
	if err = t.mfaReceipt(ctx, key, meaning, t.Actor, event, MFAResult{Status: out.Status}); err != nil {
		return nil, err
	}
	return out, t.Tx.Commit(ctx)
}

// ConfirmMFAEnrollment turns MFA on after the person types a code from the
// app, then revokes every browser session the account already had: they were
// opened with the credential alone, so the next sign-in needs a code.
func (s *Store) ConfirmMFAEnrollment(ctx context.Context, scope Scope, key, code string, mfa *secure.MFAKey) (*MFAResult, error) {
	return s.changeMFA(ctx, scope, key, code, mfa, "confirm")
}

// DisableMFA turns the caller's own MFA off. An active enrollment needs a
// current code or an unused recovery code; a pending one is simply cancelled.
func (s *Store) DisableMFA(ctx context.Context, scope Scope, key, code string, mfa *secure.MFAKey) (*MFAResult, error) {
	return s.changeMFA(ctx, scope, key, code, mfa, "disable")
}

func (s *Store) changeMFA(ctx context.Context, scope Scope, key, code string, mfa *secure.MFAKey, operation string) (*MFAResult, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	t, err := s.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	if err = t.mfaBegin(ctx, key); err != nil {
		return nil, err
	}
	meaning := secure.Digest([]byte("mfa-" + operation + ".v1"))
	out := &MFAResult{}
	if _, replayed, err := t.mfaReplay(ctx, key, meaning, out); err != nil || replayed {
		if err != nil {
			return nil, err
		}
		out.Replayed = true
		return out, t.Tx.Commit(ctx)
	}
	old, err := t.mfaRow(ctx, t.Actor, true)
	if err != nil {
		return nil, err
	}
	if old == nil || operation == "confirm" && old.State != "pending" || operation == "disable" && old.State == "disabled" {
		return nil, ErrMFAState
	}
	// A browser-session caller's own session is about to be revoked, so the
	// authority recheck happens before any change.
	if err = t.Reauthorize(ctx); err != nil {
		return nil, err
	}
	now, err := t.DatabaseTime(ctx)
	if err != nil {
		return nil, err
	}
	next := old
	if !(operation == "disable" && old.State == "pending") {
		if code == "" {
			return nil, ErrMFARequired
		}
		checked, err := t.checkMFA(mfa, t.Actor, old, code, now, operation == "disable")
		if errors.Is(err, ErrMFAInvalid) {
			return nil, t.recordMFAFailure(ctx, t.Actor, old, checked)
		}
		if err != nil {
			return nil, err
		}
		next = checked
	} else {
		copied := *old
		next = &copied
	}
	next.Operation = operation
	if operation == "confirm" {
		next.State = "active"
	} else {
		next.State, next.KeyID, next.Sealed, next.Recovery, next.Failures, next.LockedUntil = "disabled", nil, nil, []string{}, 0, nil
		// No passkey outlives the two-step sign-in it belongs to.
		if _, err = t.removeAllPasskeys(ctx, t.Actor); err != nil {
			return nil, err
		}
	}
	event, err := t.saveMFA(ctx, t.Actor, old, next)
	if err != nil {
		return nil, err
	}
	if operation == "confirm" {
		if out.RevokedSessions, err = t.revokeOwnBrowserSessions(ctx); err != nil {
			return nil, err
		}
	}
	out.Status = next.status(t.Actor)
	if err = t.mfaReceipt(ctx, key, meaning, t.Actor, event, out); err != nil {
		return nil, err
	}
	return out, t.Tx.Commit(ctx)
}

// ResetMFA is the administrator's recovery path for a person who lost both
// the app and the recovery codes: a root admin with accounts_manage turns
// another account's MFA off so it can enroll again. Nobody resets their own.
func (s *Store) ResetMFA(ctx context.Context, scope Scope, key, account string) (*MFAResult, error) {
	if !ValidID(account) {
		return nil, ErrMFAInput
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	t, err := s.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	if err = t.mfaBegin(ctx, key); err != nil {
		return nil, err
	}
	if err = t.requireRoot("admin", "accounts_manage"); err != nil {
		return nil, err
	}
	if account == t.Actor {
		return nil, ErrForbidden
	}
	meaning := secure.Digest([]byte("mfa-reset.v1\x00" + account))
	out := &MFAResult{}
	if _, replayed, err := t.mfaReplay(ctx, key, meaning, out); err != nil || replayed {
		if err != nil {
			return nil, err
		}
		out.Replayed = true
		return out, t.Tx.Commit(ctx)
	}
	// The target's own sign-in lock, so a reset never races its sign-in.
	if _, err = t.Tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, t.Scope.Tenant+":"+t.Scope.Partner+":"+account+":browser-sessions"); err != nil {
		return nil, err
	}
	old, err := t.mfaRow(ctx, account, true)
	if err != nil {
		return nil, err
	}
	if old == nil || old.State == "disabled" {
		return nil, ErrMFAState
	}
	if err = t.Reauthorize(ctx); err != nil {
		return nil, err
	}
	next := *old
	next.Operation, next.State, next.KeyID, next.Sealed, next.Recovery, next.Failures, next.LockedUntil = "reset", "disabled", nil, nil, []string{}, 0, nil
	// A reset is for a person who lost their second step; their passkeys go
	// with it, exactly as when they turn it off themselves.
	if _, err = t.removeAllPasskeys(ctx, account); err != nil {
		return nil, err
	}
	event, err := t.saveMFA(ctx, account, old, &next)
	if err != nil {
		return nil, err
	}
	out.Status = next.status(account)
	if err = t.mfaReceipt(ctx, key, meaning, account, event, out); err != nil {
		return nil, err
	}
	return out, t.Tx.Commit(ctx)
}

// MaxMFARekeyBatch bounds one rekey pass, so a rotation of many accounts is
// a series of short transactions rather than one long one.
const MaxMFARekeyBatch = 500

// MFARekeyResult reports one rekey pass. Remaining enrollments are still
// sealed with the previous key (another pass moves them); OtherKeys are
// sealed with neither key and need an administrator reset; Unopened did not
// open with the previous key they name and were left unchanged.
type MFARekeyResult struct {
	FromKeyID string `json:"from_key_id"`
	ToKeyID   string `json:"to_key_id"`
	Rekeyed   int    `json:"rekeyed"`
	Remaining int    `json:"remaining"`
	OtherKeys int    `json:"other_keys"`
	Unopened  int    `json:"unopened"`
	Replayed  bool   `json:"replayed"`
}

// RekeyMFA moves this partner's MFA enrollments from the previous
// deployment key to the current one, like a locksmith re-cutting each lock
// to the new key while both keys still open it: every seed is opened with
// the key it names and sealed again with the new key, and nothing else about
// the enrollment changes, so authenticator apps and recovery codes keep
// working. keys must carry the previous key (secure.LoadMFAKeys). Only a
// root admin with accounts_manage may do this, PostgreSQL checks each row's
// exact rekey event, and an enrollment that a sign-in holds right now is
// left for the next pass.
func (s *Store) RekeyMFA(ctx context.Context, scope Scope, key string, keys *secure.MFAKey) (*MFARekeyResult, error) {
	if keys == nil || keys.PreviousID() == "" {
		return nil, ErrMFAUnavailable
	}
	from := keys.For(keys.PreviousID())
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	t, err := s.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	if err = t.mfaBegin(ctx, key); err != nil {
		return nil, err
	}
	if err = t.requireRoot("admin", "accounts_manage"); err != nil {
		return nil, err
	}
	meaning := secure.Digest([]byte("mfa-rekey.v1\x00" + from.ID() + "\x00" + keys.ID()))
	out := &MFARekeyResult{}
	if _, replayed, err := t.mfaReplay(ctx, key, meaning, out); err != nil || replayed {
		if err != nil {
			return nil, err
		}
		out.Replayed = true
		return out, t.Tx.Commit(ctx)
	}
	out.FromKeyID, out.ToKeyID = from.ID(), keys.ID()
	rows, err := t.Tx.Query(ctx, `SELECT actor_id::text FROM account_mfa WHERE key_id=$1 AND state IN ('pending','active') ORDER BY actor_id LIMIT $2 FOR UPDATE SKIP LOCKED`, from.ID(), MaxMFARekeyBatch)
	if err != nil {
		return nil, err
	}
	accounts, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, err
	}
	var firstAccount, firstEvent string
	for _, account := range accounts {
		old, err := t.mfaRow(ctx, account, true)
		if err != nil {
			return nil, err
		}
		if old == nil || old.KeyID == nil || *old.KeyID != from.ID() {
			continue
		}
		sealed, err := from.Reseal(old.Sealed, secure.MFASeedAAD(t.Scope.Tenant, t.Scope.Partner, account, old.Enrollment), keys)
		if err != nil {
			out.Unopened++
			continue
		}
		next := *old
		next.Recovery = slices.Clone(old.Recovery)
		id := keys.ID()
		next.Operation, next.KeyID, next.Sealed = "rekey", &id, sealed
		event, err := t.saveMFA(ctx, account, old, &next)
		if err != nil {
			return nil, err
		}
		if firstEvent == "" {
			firstAccount, firstEvent = account, event
		}
		out.Rekeyed++
	}
	if err = t.Tx.QueryRow(ctx, `SELECT count(*) FILTER (WHERE key_id=$1),count(*) FILTER (WHERE key_id NOT IN ($1,$2)) FROM account_mfa WHERE state IN ('pending','active')`,
		from.ID(), keys.ID()).Scan(&out.Remaining, &out.OtherKeys); err != nil {
		return nil, err
	}
	// A pass that moved nothing changed nothing, so it has no receipt to
	// replay; a pass that moved something is answered the same way again.
	if firstEvent != "" {
		if err = t.mfaReceipt(ctx, key, meaning, firstAccount, firstEvent, out); err != nil {
			return nil, err
		}
	}
	return out, t.Tx.Commit(ctx)
}

func (t *Transaction) revokeOwnBrowserSessions(ctx context.Context) (int, error) {
	rows, err := t.Tx.Query(ctx, `SELECT session_id::text,secret_hash,credential_hash,request_key,namespace_root,authority_revision,lifetime_seconds,expires_at,state,revision,mfa_event_id::text FROM browser_sessions WHERE actor_id=$1 AND state='active' AND expires_at>clock_timestamp() ORDER BY session_id FOR UPDATE`, t.Actor)
	if err != nil {
		return 0, err
	}
	sessions, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (BrowserSession, error) {
		var b BrowserSession
		err := row.Scan(&b.ID, &b.SecretHash, &b.CredentialHash, &b.RequestKey, &b.Root, &b.Authority, &b.LifetimeSeconds, &b.ExpiresAt, &b.State, &b.Revision, &b.MFAEventID)
		return b, err
	})
	if err != nil {
		return 0, err
	}
	for _, b := range sessions {
		b.State, b.Revision = "revoked", b.Revision+1
		event, err := t.Append(ctx, "BrowserSessionChanged", b.ID, b)
		if err != nil {
			return 0, err
		}
		if _, err = t.Tx.Exec(ctx, `UPDATE browser_sessions SET state=$1,revision=$2,changed_event_id=$3 WHERE session_id=$4 AND actor_id=$5`, b.State, b.Revision, event, b.ID, t.Actor); err != nil {
			return 0, err
		}
	}
	return len(sessions), nil
}

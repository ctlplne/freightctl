//go:build integration

package store

import (
	"encoding/base32"
	"errors"
	"path/filepath"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/jackc/pgx/v5/pgconn"
)

func testMFAKey(t *testing.T) *secure.MFAKey {
	t.Helper()
	path := filepath.Join(t.TempDir(), "mfa-key")
	if err := secure.WriteToken(path); err != nil {
		t.Fatal(err)
	}
	k, err := secure.LoadMFAKey(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(k.Close)
	return k
}

func enrollmentSeed(t *testing.T, e *MFAEnrollment) []byte {
	t.Helper()
	seed, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(e.Secret)
	if err != nil || len(seed) != 20 {
		t.Fatal("enrollment secret is not a 20-byte base32 seed")
	}
	return seed
}

// waitForFreshStep keeps the test away from a 30-second boundary so the
// three accepted steps (previous, current, next) stay fixed while it runs.
func waitForFreshStep() int64 {
	for time.Now().Unix()%secure.TOTPPeriod > secure.TOTPPeriod-8 {
		time.Sleep(250 * time.Millisecond)
	}
	return secure.TOTPStep(time.Now())
}

func TestAccountMFAEnrollSignInRecoverLockResetAndDatabaseRefusals(t *testing.T) {
	f := newBrowserFixture(t)
	key, otherKey := testMFAKey(t), testMFAKey(t)
	account := AccountCommand{Operation: "create", ID: secure.NewID(), CredentialHash: secure.Digest([]byte("mfa-person-credential")), Policy: &AccountPolicy{Label: "ops person", Root: "/", Permissions: []string{"read", "list"}}}
	if _, err := f.db.ChangeAccount(f.ctx, f.scope, "create-mfa-person", account); err != nil {
		t.Fatal(err)
	}
	person := Scope{Tenant: f.scope.Tenant, Partner: f.scope.Partner, TokenHash: account.CredentialHash}
	signIn := func(code string, k *secure.MFAKey) (*BrowserSession, string, error) {
		hash := secure.Digest([]byte(secure.NewID()))
		b, _, _, err := f.db.CreateBrowserSessionMFA(f.ctx, person, secure.NewID(), hash, time.Minute, MFAProof{Code: code, Key: k})
		return b, hash, err
	}
	live := func(hash string) bool {
		_, _, err := f.db.BrowserScope(f.ctx, f.scope.Tenant, f.scope.Partner, hash)
		return err == nil
	}
	status := func() *MFAStatus {
		t.Helper()
		s, err := f.db.MFAStatusOf(f.ctx, person, "")
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	if s := status(); s.State != "none" {
		t.Fatal("a new account has no MFA", s)
	}
	_, before, err := signIn("", nil)
	if err != nil {
		t.Fatal(err)
	}

	// Enrollment: shown once, re-shown only for the same request key.
	e, err := f.db.BeginMFAEnrollment(f.ctx, person, "enroll-1", key, "freightctl")
	if err != nil || e.Status.State != "pending" || len(e.RecoveryCodes) != 10 || e.Replayed {
		t.Fatal("enrollment", err, e)
	}
	again, err := f.db.BeginMFAEnrollment(f.ctx, person, "enroll-1", key, "freightctl")
	if err != nil || !again.Replayed || again.Secret != e.Secret || again.RecoveryCodes[9] != e.RecoveryCodes[9] {
		t.Fatal("enrollment retry must show the same secret", err)
	}
	if _, err = f.db.BeginMFAEnrollment(f.ctx, person, "enroll-1", otherKey, "freightctl"); !errors.Is(err, ErrMFAUnavailable) {
		t.Fatal("another deployment key opened the pending seed", err)
	}
	seed := enrollmentSeed(t, e)
	// Pending is not enforced yet.
	_, pendingSession, err := signIn("", nil)
	if err != nil {
		t.Fatal("pending MFA must not block sign-in", err)
	}
	step := waitForFreshStep()
	if _, err = f.db.ConfirmMFAEnrollment(f.ctx, person, "confirm-wrong", secure.TOTPCodeForTest(seed, step-4), key); !errors.Is(err, ErrMFAInvalid) {
		t.Fatal("a stale code confirmed", err)
	}
	if _, err = f.db.ConfirmMFAEnrollment(f.ctx, person, "confirm-recovery", e.RecoveryCodes[0], key); !errors.Is(err, ErrMFAInvalid) {
		t.Fatal("a recovery code confirmed the app", err)
	}
	if s := status(); s.Failures != 2 || s.State != "pending" || s.RecoveryCodesRemaining != 10 {
		t.Fatal("failed confirmations must be counted and committed", s)
	}
	confirmed, err := f.db.ConfirmMFAEnrollment(f.ctx, person, "confirm-1", secure.TOTPCodeForTest(seed, step-1), key)
	if err != nil || confirmed.Status.State != "active" || confirmed.RevokedSessions != 2 || confirmed.Status.Failures != 0 {
		t.Fatal("confirmation", err, confirmed)
	}
	if replay, err := f.db.ConfirmMFAEnrollment(f.ctx, person, "confirm-1", "", key); err != nil || !replay.Replayed || replay.RevokedSessions != 2 {
		t.Fatal("confirmation retry", err, replay)
	}
	if live(before) || live(pendingSession) {
		t.Fatal("sessions opened with the credential alone survived MFA activation")
	}

	// Sign-in now needs a fresh code.
	if _, _, err = signIn("", key); !errors.Is(err, ErrMFARequired) {
		t.Fatal("sign-in without a code", err)
	}
	if _, _, err = signIn(secure.TOTPCodeForTest(seed, step-1), key); !errors.Is(err, ErrMFAInvalid) {
		t.Fatal("the confirmation code was replayed into a session", err)
	}
	if _, _, err = signIn(secure.TOTPCodeForTest(seed, step), otherKey); !errors.Is(err, ErrMFAUnavailable) {
		t.Fatal("a different deployment key must fail closed", err)
	}
	if _, _, err = signIn(secure.TOTPCodeForTest(seed, step), nil); !errors.Is(err, ErrMFAUnavailable) {
		t.Fatal("a server without the key must fail closed", err)
	}
	b, hash, err := signIn(secure.TOTPCodeForTest(seed, step), key)
	if err != nil || b.MFAEventID == nil || !live(hash) {
		t.Fatal("verified sign-in", err)
	}

	// PostgreSQL refuses a session row without fresh proof, and one proof
	// cannot admit two sessions, even if Go skipped its own check.
	raw := func(proof *string) error {
		tx, err := f.db.Begin(f.ctx, person)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Tx.Rollback(f.ctx)
		s := &BrowserSession{ID: secure.NewID(), SecretHash: secure.Digest([]byte(secure.NewID())), CredentialHash: person.TokenHash, RequestKey: secure.NewID(), Root: tx.Root, Authority: tx.AuthorityRevision, LifetimeSeconds: 60, State: "active", Revision: 1, MFAEventID: proof}
		now, _ := tx.DatabaseTime(f.ctx)
		s.ExpiresAt = now.Add(time.Minute)
		event, err := tx.Append(f.ctx, "BrowserSessionChanged", s.ID, s)
		if err != nil {
			t.Fatal(err)
		}
		_, err = tx.Tx.Exec(f.ctx, `INSERT INTO browser_sessions(tenant_id,partner_id,actor_id,session_id,secret_hash,credential_hash,request_key,namespace_root,authority_revision,lifetime_seconds,expires_at,state,revision,changed_event_id,mfa_event_id) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)`,
			person.Tenant, person.Partner, tx.Actor, s.ID, s.SecretHash, s.CredentialHash, s.RequestKey, s.Root, s.Authority, s.LifetimeSeconds, s.ExpiresAt, s.State, s.Revision, event, s.MFAEventID)
		return err
	}
	var pg *pgconn.PgError
	if err = raw(nil); !errors.As(err, &pg) || pg.Code != "42501" {
		t.Fatal("database admitted a session without MFA proof", err)
	}
	// The verification is still the account's latest MFA change here, so only
	// the one-session-per-proof index stands in the way.
	if err = raw(b.MFAEventID); !errors.As(err, &pg) || pg.Code != "23505" {
		t.Fatal("database admitted a second session on one verification", err)
	}
	if _, _, err = signIn(secure.TOTPCodeForTest(seed, step), key); !errors.Is(err, ErrMFAInvalid) {
		t.Fatal("one code opened two sessions", err)
	}
	// A direct edit that is a valid "turn off" in every way except that it
	// reuses the previous event instead of writing its own is refused too.
	tx, err := f.db.Begin(f.ctx, person)
	if err != nil {
		t.Fatal(err)
	}
	_, err = tx.Tx.Exec(f.ctx, `UPDATE account_mfa SET operation='disable',failures=0,locked_until=NULL,state='disabled',key_id=NULL,sealed_seed=NULL,recovery_digests='{}',revision=revision+1,changed_by=actor_id WHERE actor_id=$1`, tx.Actor)
	// Roll back before judging, so a failure releases the connection instead
	// of leaving the pool waiting on an open transaction.
	tx.Tx.Rollback(f.ctx)
	if !errors.As(err, &pg) || pg.Code != "23514" {
		t.Fatal("MFA row changed without event proof", err)
	}

	// Recovery codes work once each.
	if _, rh, err := signIn(e.RecoveryCodes[3], key); err != nil || !live(rh) {
		t.Fatal("recovery sign-in", err)
	}
	if _, _, err = signIn(e.RecoveryCodes[3], key); !errors.Is(err, ErrMFAInvalid) {
		t.Fatal("a recovery code worked twice", err)
	}
	if s := status(); s.RecoveryCodesRemaining != 9 || s.Failures != 1 {
		t.Fatal("recovery bookkeeping", s)
	}

	// Lockout: the fifth consecutive failure locks for 15 minutes, and then
	// even a correct code is refused without being spent.
	for i := 0; i < 4; i++ {
		if _, _, err = signIn(secure.TOTPCodeForTest(seed, step-6-int64(i)), key); !errors.Is(err, ErrMFAInvalid) {
			t.Fatal("wrong code", i, err)
		}
	}
	s := status()
	if s.Failures != 5 || s.LockedUntil == nil || time.Until(*s.LockedUntil) < 14*time.Minute || time.Until(*s.LockedUntil) > 15*time.Minute {
		t.Fatal("lockout not recorded", s)
	}
	if _, _, err = signIn(secure.TOTPCodeForTest(seed, step+1), key); !errors.Is(err, ErrMFALocked) {
		t.Fatal("a locked account signed in", err)
	}

	// Administrator recovery: a different root account manager resets it;
	// nobody resets their own, and an ordinary account cannot reset anyone.
	if _, err = f.db.ResetMFA(f.ctx, person, "reset-admin", secure.NewID()); !errors.Is(err, ErrForbidden) {
		t.Fatal("an ordinary account reset MFA", err)
	}
	adminIdentity, err := f.db.Identity(f.ctx, f.scope)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.db.ResetMFA(f.ctx, f.scope, "reset-self", adminIdentity.Actor); !errors.Is(err, ErrForbidden) {
		t.Fatal("an administrator reset their own MFA", err)
	}
	other, err := f.db.MFAStatusOf(f.ctx, f.scope, account.ID)
	if err != nil || other.State != "active" || other.LockedUntil == nil {
		t.Fatal("administrator status view", err, other)
	}
	if _, err = f.db.MFAStatusOf(f.ctx, person, adminIdentity.Actor); !errors.Is(err, ErrForbidden) {
		t.Fatal("an ordinary account read another's MFA", err)
	}
	reset, err := f.db.ResetMFA(f.ctx, f.scope, "reset-person", account.ID)
	if err != nil || reset.Status.State != "disabled" || reset.Status.LastOperation != "reset" || reset.Status.ChangedBy != adminIdentity.Actor {
		t.Fatal("administrator reset", err, reset)
	}
	if _, after, err := signIn("", nil); err != nil || !live(after) {
		t.Fatal("after reset the credential alone signs in again", err)
	}

	// Re-enroll and turn it off with a current code.
	e2, err := f.db.BeginMFAEnrollment(f.ctx, person, "enroll-2", key, "freightctl")
	if err != nil || e2.Secret == e.Secret {
		t.Fatal("re-enrollment must draw a new seed", err)
	}
	seed2 := enrollmentSeed(t, e2)
	step = waitForFreshStep()
	if _, err = f.db.ConfirmMFAEnrollment(f.ctx, person, "confirm-2", secure.TOTPCodeForTest(seed2, step), key); err != nil {
		t.Fatal(err)
	}
	if _, err = f.db.BeginMFAEnrollment(f.ctx, person, "enroll-3", key, "freightctl"); !errors.Is(err, ErrMFAState) {
		t.Fatal("enrollment replaced an active seed", err)
	}
	if _, err = f.db.DisableMFA(f.ctx, person, "disable-1", secure.TOTPCodeForTest(seed, step+1), key); !errors.Is(err, ErrMFAInvalid) {
		t.Fatal("the old seed's code disabled the new enrollment", err)
	}
	off, err := f.db.DisableMFA(f.ctx, person, "disable-2", secure.TOTPCodeForTest(seed2, step+1), key)
	if err != nil || off.Status.State != "disabled" || off.Status.RecoveryCodesRemaining != 0 {
		t.Fatal("disable", err, off)
	}
}

//go:build integration

package store

import (
	"errors"
	"path/filepath"
	"slices"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/jackc/pgx/v5/pgconn"
)

// A rotation of the deployment MFA key: an active, a pending and a locked
// enrollment, all sealed with the old key, move to the new key and nothing
// else about them changes. A server holding only the new key then signs
// them in with the same authenticator codes and recovery codes, a server
// holding only the old key fails closed, the lock still holds, and the
// pending enrollment can still be confirmed. Only a root account manager
// may rekey, a replay answers the same, and PostgreSQL refuses a rekey row
// that changes anything besides the key and the sealed seed.
func TestMFARekeyMovesEnrollmentsToTheNewKeyAndNothingElse(t *testing.T) {
	f := newBrowserFixture(t)
	ctx := f.ctx
	dir := t.TempDir()
	oldPath, newPath := filepath.Join(dir, "old"), filepath.Join(dir, "new")
	for _, p := range []string{oldPath, newPath} {
		if err := secure.WriteToken(p); err != nil {
			t.Fatal(err)
		}
	}
	load := func(current, previous string) *secure.MFAKey {
		t.Helper()
		k, err := secure.LoadMFAKeys(current, previous)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(k.Close)
		return k
	}
	old, fresh, ring := load(oldPath, ""), load(newPath, ""), load(newPath, oldPath)

	type person struct {
		id    string
		scope Scope
		seed  []byte
		codes []string
	}
	add := func(label string) *person {
		t.Helper()
		p := &person{id: secure.NewID()}
		credential := secure.Digest([]byte("rekey-" + label + "-credential"))
		if _, err := f.db.ChangeAccount(ctx, f.scope, "create-"+label, AccountCommand{Operation: "create", ID: p.id, CredentialHash: credential,
			Policy: &AccountPolicy{Label: label, Root: "/", Permissions: []string{"read", "list"}}}); err != nil {
			t.Fatal(err)
		}
		p.scope = Scope{Tenant: f.scope.Tenant, Partner: f.scope.Partner, TokenHash: credential}
		e, err := f.db.BeginMFAEnrollment(ctx, p.scope, "enroll-"+label, old, "freightctl")
		if err != nil {
			t.Fatal(err)
		}
		p.seed, p.codes = enrollmentSeed(t, e), e.RecoveryCodes
		return p
	}
	signIn := func(p *person, code string, k *secure.MFAKey) error {
		_, _, _, err := f.db.CreateBrowserSessionMFA(ctx, p.scope, secure.NewID(), secure.Digest([]byte(secure.NewID())), time.Minute, MFAProof{Code: code, Key: k})
		return err
	}
	status := func(p *person) MFAStatus {
		t.Helper()
		s, err := f.db.MFAStatusOf(ctx, f.scope, p.id)
		if err != nil {
			t.Fatal(err)
		}
		return *s
	}
	step := waitForFreshStep()
	alice, bob, carol := add("alice"), add("bob"), add("carol")
	for _, p := range []*person{alice, carol} {
		if _, err := f.db.ConfirmMFAEnrollment(ctx, p.scope, "confirm", secure.TOTPCodeForTest(p.seed, step-1), old); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < MFAMaxFailures; i++ {
		if err := signIn(carol, secure.TOTPCodeForTest(carol.seed, step-6-int64(i)), old); !errors.Is(err, ErrMFAInvalid) {
			t.Fatal("wrong code", i, err)
		}
	}
	before := map[string]MFAStatus{}
	for _, p := range []*person{alice, bob, carol} {
		before[p.id] = status(p)
		if before[p.id].KeyID != old.ID() {
			t.Fatal("the status does not name the sealing key", before[p.id])
		}
	}
	if before[carol.id].LockedUntil == nil || before[bob.id].State != "pending" || before[alice.id].State != "active" {
		t.Fatal("setup", before)
	}

	// Only a root account manager rekeys, and only with the previous key.
	if _, err := f.db.RekeyMFA(ctx, alice.scope, "rekey-by-alice", ring); !errors.Is(err, ErrForbidden) {
		t.Fatal("an ordinary account rekeyed", err)
	}
	if _, err := f.db.RekeyMFA(ctx, f.scope, "rekey-no-previous", fresh); !errors.Is(err, ErrMFAUnavailable) {
		t.Fatal("rekeyed without the previous key", err)
	}

	// While both keys are loaded, sign-in works before the move.
	if err := signIn(alice, secure.TOTPCodeForTest(alice.seed, step), ring); err != nil {
		t.Fatal("the overlap did not open a seed still under the previous key", err)
	}
	before[alice.id] = status(alice)

	r, err := f.db.RekeyMFA(ctx, f.scope, "rekey-1", ring)
	if err != nil || r.Rekeyed != 3 || r.Remaining != 0 || r.OtherKeys != 0 || r.Unopened != 0 || r.Replayed || r.FromKeyID != old.ID() || r.ToKeyID != fresh.ID() {
		t.Fatal("rekey", err, r)
	}
	for _, p := range []*person{alice, bob, carol} {
		got, want := status(p), before[p.id]
		if got.KeyID != fresh.ID() || got.Revision != want.Revision+1 || got.LastOperation != "rekey" || got.ChangedBy == "" {
			t.Fatal("the move", got, want)
		}
		got.KeyID, got.Revision, got.LastOperation, got.ChangedBy = want.KeyID, want.Revision, want.LastOperation, want.ChangedBy
		if got.LockedUntil != nil && want.LockedUntil != nil && got.LockedUntil.Equal(*want.LockedUntil) {
			got.LockedUntil = want.LockedUntil
		}
		if got.State != want.State || got.EnrollmentID != want.EnrollmentID || got.RecoveryCodesRemaining != want.RecoveryCodesRemaining || got.Failures != want.Failures ||
			(got.LockedUntil == nil) != (want.LockedUntil == nil) || got.LockedUntil != nil && !got.LockedUntil.Equal(*want.LockedUntil) {
			t.Fatal("the rekey changed more than the key", got, want)
		}
	}
	if again, err := f.db.RekeyMFA(ctx, f.scope, "rekey-1", ring); err != nil || !again.Replayed || again.Rekeyed != 3 || again.Remaining != 0 {
		t.Fatal("replay", err, again)
	}
	if next, err := f.db.RekeyMFA(ctx, f.scope, "rekey-2", ring); err != nil || next.Rekeyed != 0 || next.Remaining != 0 || next.Replayed {
		t.Fatal("a second pass", err, next)
	}

	// The same codes now open with the new key alone; the old key fails
	// closed; the lock still holds; the pending enrollment confirms.
	step = waitForFreshStep()
	if err = signIn(alice, secure.TOTPCodeForTest(alice.seed, step+1), old); !errors.Is(err, ErrMFAUnavailable) {
		t.Fatal("the old key still opens a moved seed", err)
	}
	if err = signIn(alice, secure.TOTPCodeForTest(alice.seed, step+1), fresh); err != nil {
		t.Fatal("the authenticator app stopped working after the move", err)
	}
	if err = signIn(alice, alice.codes[0], fresh); err != nil {
		t.Fatal("a recovery code stopped working after the move", err)
	}
	if err = signIn(carol, secure.TOTPCodeForTest(carol.seed, step), fresh); !errors.Is(err, ErrMFALocked) {
		t.Fatal("the move lifted a lock", err)
	}
	if _, err = f.db.ConfirmMFAEnrollment(ctx, bob.scope, "confirm-after-move", secure.TOTPCodeForTest(bob.seed, step), fresh); err != nil {
		t.Fatal("a pending enrollment cannot be confirmed after the move", err)
	}

	// PostgreSQL itself refuses a rekey row that changes anything else, and a
	// rekey by anyone but a root account manager; the unedited move back is
	// the valid control.
	forge := func(by Scope, p *person, edit func(*mfaRow)) error {
		t.Helper()
		tx, err := f.db.Begin(ctx, by)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Tx.Rollback(ctx)
		row, err := tx.mfaRow(ctx, p.id, true)
		if err != nil || row == nil {
			t.Fatal(err)
		}
		next := *row
		next.Recovery = slices.Clone(row.Recovery)
		oldID := old.ID()
		next.Operation, next.KeyID = "rekey", &oldID
		if next.Sealed, err = fresh.Reseal(row.Sealed, secure.MFASeedAAD(f.scope.Tenant, f.scope.Partner, p.id, row.Enrollment), old); err != nil {
			t.Fatal(err)
		}
		edit(&next)
		_, err = tx.saveMFA(ctx, p.id, row, &next)
		return err
	}
	var pg *pgconn.PgError
	if err = forge(f.scope, alice, func(*mfaRow) {}); err != nil {
		t.Fatal("the valid control was refused", err)
	}
	for name, edit := range map[string]func(*mfaRow){
		"spends a recovery code": func(r *mfaRow) { r.Recovery = r.Recovery[1:] },
		"resets failures":        func(r *mfaRow) { r.Failures = 3 },
		"moves the step":         func(r *mfaRow) { r.LastStep++ },
		"keeps the same key":     func(r *mfaRow) { id := fresh.ID(); r.KeyID = &id },
		"turns MFA on":           func(r *mfaRow) { r.State = "pending" },
		"swaps the enrollment":   func(r *mfaRow) { r.Enrollment = secure.NewID() },
	} {
		if err = forge(f.scope, alice, edit); !errors.As(err, &pg) || pg.Code != "23514" {
			t.Fatal("PostgreSQL accepted a rekey that", name, err)
		}
	}
	if err = forge(f.scope, carol, func(r *mfaRow) { r.LockedUntil, r.Failures = nil, 0 }); !errors.As(err, &pg) || pg.Code != "23514" {
		t.Fatal("PostgreSQL accepted a rekey that lifts a lock", err)
	}
	if err = forge(alice.scope, alice, func(*mfaRow) {}); !errors.As(err, &pg) || pg.Code != "42501" {
		t.Fatal("PostgreSQL accepted a rekey by an ordinary account", err)
	}
}

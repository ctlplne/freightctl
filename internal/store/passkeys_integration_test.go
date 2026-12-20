//go:build integration

package store

import (
	"context"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/crypto/webauthntest"
	"github.com/jackc/pgx/v5/pgconn"
)

func refusedBy(err error, code, words string) bool {
	var pg *pgconn.PgError
	return errors.As(err, &pg) && pg.Code == code && strings.Contains(pg.Message, words)
}

// TestPasskeysAddSignInRemoveAndDatabaseRefusals drives passkeys through the
// store with a software authenticator, then forges each step PostgreSQL must
// refuse on its own: a passkey added with the credential alone, a use
// without a spent challenge, a counter going back, a deleted row, and two-step
// sign-in turned off with a passkey left behind.
func TestPasskeysAddSignInRemoveAndDatabaseRefusals(t *testing.T) {
	f := newBrowserFixture(t)
	key := testMFAKey(t)
	rp, err := NewPasskeyOrigin("https://files.example.test")
	if err != nil || rp.RPID != "files.example.test" || rp.Origin != "https://files.example.test" {
		t.Fatal("origin", rp, err)
	}
	for _, bad := range []string{"http://files.example.test", "https://127.0.0.1:8443", "https://[::1]", "https://files.example.test/app", "https://Files.example.test",
		"https://files.example.test?x=1", "https://user@files.example.test", "https://files.example.test:0443", "https://files.example.test:", "https://-files.example.test"} {
		if _, err = NewPasskeyOrigin(bad); !errors.Is(err, ErrPasskeyInput) {
			t.Fatal("accepted passkey origin", bad)
		}
	}
	account := AccountCommand{Operation: "create", ID: secure.NewID(), CredentialHash: secure.Digest([]byte("passkey-person-credential")), Policy: &AccountPolicy{Label: "passkey person", Root: "/", Permissions: []string{"read", "list"}}}
	if _, err = f.db.ChangeAccount(f.ctx, f.scope, "create-passkey-person", account); err != nil {
		t.Fatal(err)
	}
	person := Scope{Tenant: f.scope.Tenant, Partner: f.scope.Partner, TokenHash: account.CredentialHash}
	signIn := func(proof MFAProof) (Scope, *BrowserSession, error) {
		hash := secure.Digest([]byte(secure.NewID()))
		b, _, _, err := f.db.CreateBrowserSessionMFA(f.ctx, person, secure.NewID(), hash, time.Minute, proof)
		if err != nil {
			return Scope{}, nil, err
		}
		s, _, err := f.db.BrowserScope(f.ctx, f.scope.Tenant, f.scope.Partner, hash)
		return s, b, err
	}
	// Every transaction this test opens is rolled back even when an
	// assertion stops it early, so closing the pool never waits on one.
	rollbackLater := func(tx *Transaction) {
		t.Cleanup(func() { _ = tx.Tx.Rollback(context.Background()) })
	}
	challengeOf := func(c *PasskeyCeremony) []byte {
		t.Helper()
		b, err := base64.RawURLEncoding.DecodeString(c.Challenge)
		if err != nil || len(b) != 32 || c.RPID != rp.RPID {
			t.Fatal("ceremony", c, err)
		}
		return b
	}

	// Passkeys exist only beside an active two-step sign-in.
	plain, _, err := signIn(MFAProof{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.db.BeginPasskeyRegistration(f.ctx, plain, rp); !errors.Is(err, ErrPasskeyNeedsMFA) {
		t.Fatal("a passkey was offered without two-step sign-in", err)
	}
	if _, err = f.db.BeginPasskeySignIn(f.ctx, person, rp); !errors.Is(err, ErrPasskeyNeedsMFA) {
		t.Fatal("passkey sign-in without two-step sign-in", err)
	}
	e, err := f.db.BeginMFAEnrollment(f.ctx, person, "enroll", key, "freightctl")
	if err != nil {
		t.Fatal(err)
	}
	seed := enrollmentSeed(t, e)
	step := waitForFreshStep()
	if _, err = f.db.ConfirmMFAEnrollment(f.ctx, person, "confirm", secure.TOTPCodeForTest(seed, step-1), key); err != nil {
		t.Fatal(err)
	}

	// Adding one needs a session that passed the second step, and an origin.
	if _, err = f.db.BeginPasskeyRegistration(f.ctx, person, rp); !errors.Is(err, ErrPasskeySession) {
		t.Fatal("the credential alone began adding a passkey", err)
	}
	session, _, err := signIn(MFAProof{Code: secure.TOTPCodeForTest(seed, step), Key: key})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.db.BeginPasskeyRegistration(f.ctx, session, PasskeyOrigin{}); !errors.Is(err, ErrPasskeyUnavailable) {
		t.Fatal("no origin configured", err)
	}
	c, err := f.db.BeginPasskeyRegistration(f.ctx, session, rp)
	if err != nil || len(c.CredentialIDs) != 0 || c.UserID == "" || c.UserName != account.ID {
		t.Fatal("registration ceremony", c, err)
	}
	desk, err := webauthntest.New(rp.Origin, rp.RPID)
	if err != nil {
		t.Fatal(err)
	}
	// A look-alike page's answer is refused and leaves the challenge unspent.
	lookalike, err := webauthntest.New("https://files.example.test.evil.example", rp.RPID)
	if err != nil {
		t.Fatal(err)
	}
	att, cd := lookalike.Register(challengeOf(c))
	if _, err = f.db.FinishPasskeyRegistration(f.ctx, session, "add-lookalike", PasskeyAttestation{Label: "Look-alike", ClientDataJSON: cd, AttestationObject: att}, rp); !errors.Is(err, ErrPasskeyRejected) {
		t.Fatal("another origin registered", err)
	}
	att, cd = desk.Register(challengeOf(c))
	if _, err = f.db.FinishPasskeyRegistration(f.ctx, session, "add-bad-label", PasskeyAttestation{Label: " Desk key", ClientDataJSON: cd, AttestationObject: att}, rp); !errors.Is(err, ErrPasskeyInput) {
		t.Fatal("a padded label", err)
	}
	added, err := f.db.FinishPasskeyRegistration(f.ctx, session, "add-desk", PasskeyAttestation{Label: "Desk key", ClientDataJSON: cd, AttestationObject: att}, rp)
	if err != nil || added.Replayed || added.Passkey.Label != "Desk key" || added.Passkey.RPID != rp.RPID || added.Passkey.Algorithm != -7 || added.Passkey.State != "active" {
		t.Fatal("registration", added, err)
	}
	if again, err := f.db.FinishPasskeyRegistration(f.ctx, session, "add-desk", PasskeyAttestation{Label: "Desk key", ClientDataJSON: cd, AttestationObject: att}, rp); err != nil || !again.Replayed || again.Passkey.ID != added.Passkey.ID {
		t.Fatal("a retried registration must return the original", again, err)
	}
	if _, err = f.db.FinishPasskeyRegistration(f.ctx, session, "add-desk-twice", PasskeyAttestation{Label: "Desk key", ClientDataJSON: cd, AttestationObject: att}, rp); !errors.Is(err, ErrPasskeyRejected) {
		t.Fatal("a spent register challenge was accepted again", err)
	}
	list, err := f.db.Passkeys(f.ctx, session)
	if err != nil || len(list) != 1 || list[0].ID != added.Passkey.ID {
		t.Fatal("list", list, err)
	}

	// Signing in with it.
	assertion := func(c *PasskeyCeremony, a *webauthntest.Authenticator, origin, rpID string) *PasskeyAssertion {
		ad, cd, sig := a.Assert(challengeOf(c), origin, rpID)
		return &PasskeyAssertion{CredentialID: a.ID, AuthenticatorData: ad, ClientDataJSON: cd, Signature: sig}
	}
	if _, err = f.db.BeginPasskeySignIn(f.ctx, session, rp); !errors.Is(err, ErrPasskeyInput) {
		t.Fatal("a session began a sign-in ceremony", err)
	}
	c, err = f.db.BeginPasskeySignIn(f.ctx, person, rp)
	if err != nil || len(c.CredentialIDs) != 1 || c.CredentialIDs[0] != base64.RawURLEncoding.EncodeToString(desk.ID) {
		t.Fatal("sign-in ceremony", c, err)
	}
	if _, _, err = signIn(MFAProof{Passkey: assertion(c, desk, "https://files.example.test.evil.example", rp.RPID), Origin: rp}); !errors.Is(err, ErrPasskeyRejected) {
		t.Fatal("a look-alike page's answer opened a session", err)
	}
	if _, _, err = signIn(MFAProof{Code: secure.TOTPCodeForTest(seed, step+1), Key: key, Passkey: assertion(c, desk, rp.Origin, rp.RPID), Origin: rp}); !errors.Is(err, ErrMFAInput) {
		t.Fatal("a code and a passkey together", err)
	}
	good := assertion(c, desk, rp.Origin, rp.RPID)
	viaKey, admitted, err := signIn(MFAProof{Passkey: good, Origin: rp})
	if err != nil || admitted.MFAEventID == nil {
		t.Fatal("passkey sign-in", err)
	}
	if _, _, err = signIn(MFAProof{Passkey: good, Origin: rp}); !errors.Is(err, ErrPasskeyRejected) {
		t.Fatal("a replayed answer opened a second session", err)
	}
	c, err = f.db.BeginPasskeySignIn(f.ctx, person, rp)
	if err != nil {
		t.Fatal(err)
	}
	desk.Count--
	if _, _, err = signIn(MFAProof{Passkey: assertion(c, desk, rp.Origin, rp.RPID), Origin: rp}); !errors.Is(err, ErrPasskeyRejected) {
		t.Fatal("a counter that did not advance (a cloned key) opened a session", err)
	}
	desk.Count++
	other, err := NewPasskeyOrigin("https://files.example.test:8443")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.db.BeginPasskeySignIn(f.ctx, person, PasskeyOrigin{Origin: "https://files.other.test", RPID: "files.other.test"}); !errors.Is(err, ErrPasskeyNotFound) {
		t.Fatal("a passkey offered at another address", err)
	}
	if _, _, err = signIn(MFAProof{Passkey: assertion(c, desk, other.Origin, rp.RPID), Origin: rp}); !errors.Is(err, ErrPasskeyRejected) {
		t.Fatal("another port's origin opened a session", err)
	}

	// The database refuses forged steps on its own.
	tx, err := f.db.Begin(f.ctx, viaKey)
	if err != nil {
		t.Fatal(err)
	}
	rollbackLater(tx)
	row, err := scanPasskey(tx.Tx.QueryRow(f.ctx, `SELECT `+passkeyColumns+` FROM account_passkeys WHERE passkey_id=$1`, added.Passkey.ID))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Tx.Exec(f.ctx, `SAVEPOINT s`); err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Tx.Exec(f.ctx, `UPDATE account_passkeys SET sign_count=sign_count+1 WHERE passkey_id=$1`, row.ID); !refusedBy(err, "23514", "exact event") {
		t.Fatal("a passkey change without its event", err)
	}
	_, _ = tx.Tx.Exec(f.ctx, `ROLLBACK TO SAVEPOINT s`)
	forged := *row
	forged.signCount, forged.LastOperation, forged.Revision = row.signCount+5, "use", row.Revision+1
	if _, err = tx.savePasskey(f.ctx, &forged, false); !refusedBy(err, "23514", "sign-in challenge") {
		t.Fatal("a use without a spent challenge", err)
	}
	_, _ = tx.Tx.Exec(f.ctx, `ROLLBACK TO SAVEPOINT s`)
	if _, err = tx.Tx.Exec(f.ctx, `DELETE FROM account_passkeys WHERE passkey_id=$1`, row.ID); err == nil {
		t.Fatal("a passkey row was deleted")
	}
	tx.Tx.Rollback(f.ctx)

	// With the credential alone, even a spent register challenge and an
	// exact event cannot add a passkey: no session passed the second step.
	tx, err = f.db.Begin(f.ctx, person)
	if err != nil {
		t.Fatal(err)
	}
	rollbackLater(tx)
	stray, err := webauthntest.New(rp.Origin, rp.RPID)
	if err != nil {
		t.Fatal(err)
	}
	ch, err := tx.issueChallenge(f.ctx, "register")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = tx.spendChallenge(f.ctx, webauthntest.ClientData("webauthn.create", rp.Origin, ch), "register"); err != nil {
		t.Fatal(err)
	}
	sneak := &passkeyRow{Passkey: Passkey{ID: secure.NewID(), Label: "Credential only", RPID: rp.RPID, Algorithm: -7, CreatedAt: time.Now().UTC().Truncate(time.Microsecond), State: "active", Revision: 1, LastOperation: "register"},
		actor: account.ID, credentialID: stray.ID, publicKey: []byte{1}, aaguid: make([]byte, 16)}
	if _, err = tx.savePasskey(f.ctx, sneak, true); !refusedBy(err, "23514", "from a session that passed it") {
		t.Fatal("the credential alone added a passkey", err)
	}
	tx.Tx.Rollback(f.ctx)

	// Turning two-step sign-in off with a passkey left behind fails at commit.
	tx, err = f.db.Begin(f.ctx, viaKey)
	if err != nil {
		t.Fatal(err)
	}
	rollbackLater(tx)
	old, err := tx.mfaRow(f.ctx, account.ID, true)
	if err != nil {
		t.Fatal(err)
	}
	next := *old
	next.Operation, next.State, next.KeyID, next.Sealed, next.Recovery, next.Failures, next.LockedUntil = "disable", "disabled", nil, nil, []string{}, 0, nil
	if _, err = tx.saveMFA(f.ctx, account.ID, old, &next); err != nil {
		t.Fatal(err)
	}
	if err = tx.Tx.Commit(f.ctx); !refusedBy(err, "23514", "remove the account's passkeys") {
		t.Fatal("two-step sign-in turned off with a passkey left", err)
	}

	// Removing one: from a session, once.
	if _, err = f.db.RemovePasskey(f.ctx, person, "remove-desk", added.Passkey.ID, rp); !errors.Is(err, ErrPasskeySession) {
		t.Fatal("the credential alone removed a passkey", err)
	}
	removed, err := f.db.RemovePasskey(f.ctx, viaKey, "remove-desk", added.Passkey.ID, rp)
	if err != nil || removed.Passkey.State != "removed" {
		t.Fatal("remove", removed, err)
	}
	if again, err := f.db.RemovePasskey(f.ctx, viaKey, "remove-desk", added.Passkey.ID, rp); err != nil || !again.Replayed {
		t.Fatal("a retried removal", again, err)
	}
	if _, err = f.db.RemovePasskey(f.ctx, viaKey, "remove-desk-again", added.Passkey.ID, rp); !errors.Is(err, ErrPasskeyNotFound) {
		t.Fatal("a removed passkey removed again", err)
	}
	if _, err = f.db.BeginPasskeySignIn(f.ctx, person, rp); !errors.Is(err, ErrPasskeyNotFound) {
		t.Fatal("a removed passkey offered", err)
	}

	// Turning two-step sign-in off removes the rest; so does a reset.
	addKey := func(s Scope, label string) *webauthntest.Authenticator {
		t.Helper()
		c, err := f.db.BeginPasskeyRegistration(f.ctx, s, rp)
		if err != nil {
			t.Fatal(err)
		}
		a, err := webauthntest.New(rp.Origin, rp.RPID)
		if err != nil {
			t.Fatal(err)
		}
		att, cd := a.Register(challengeOf(c))
		if _, err = f.db.FinishPasskeyRegistration(f.ctx, s, "add-"+strings.ReplaceAll(label, " ", "-"), PasskeyAttestation{Label: label, ClientDataJSON: cd, AttestationObject: att}, rp); err != nil {
			t.Fatal(err)
		}
		return a
	}
	addKey(viaKey, "Laptop")
	addKey(viaKey, "Phone")
	// A person who lost one key: a root account manager removes that one and
	// the rest stay. An ordinary account cannot, and nobody uses this route
	// for their own keys.
	admin, err := f.db.Identity(f.ctx, f.scope)
	if err != nil {
		t.Fatal(err)
	}
	listed, err := f.db.AccountPasskeys(f.ctx, f.scope, account.ID)
	if err != nil || len(listed) != 2 || listed[0].Label != "Laptop" || listed[1].Label != "Phone" {
		t.Fatal("a manager's view of another account's keys", listed, err)
	}
	if _, err = f.db.AccountPasskeys(f.ctx, viaKey, account.ID); !errors.Is(err, ErrForbidden) {
		t.Fatal("an ordinary account listed keys through the manager route", err)
	}
	if _, err = f.db.AccountPasskeys(f.ctx, f.scope, secure.NewID()); !errors.Is(err, ErrNotFound) {
		t.Fatal("an unknown account", err)
	}
	if _, err = f.db.RemoveAccountPasskey(f.ctx, viaKey, "person-via-manager-route", account.ID, listed[1].ID); !errors.Is(err, ErrForbidden) {
		t.Fatal("an ordinary account removed a key through the manager route", err)
	}
	if _, err = f.db.RemoveAccountPasskey(f.ctx, f.scope, "manager-own-key", admin.Actor, listed[1].ID); !errors.Is(err, ErrForbidden) {
		t.Fatal("a manager used the manager route for their own account", err)
	}
	if _, err = f.db.RemoveAccountPasskey(f.ctx, f.scope, "manager-unknown-key", account.ID, secure.NewID()); !errors.Is(err, ErrPasskeyNotFound) {
		t.Fatal("a key the account does not hold", err)
	}
	byManager, err := f.db.RemoveAccountPasskey(f.ctx, f.scope, "manager-remove-laptop", account.ID, listed[0].ID)
	if err != nil || byManager.Passkey.State != "removed" || byManager.Passkey.Label != "Laptop" {
		t.Fatal("a manager removing one lost key", byManager, err)
	}
	if again, err := f.db.RemoveAccountPasskey(f.ctx, f.scope, "manager-remove-laptop", account.ID, listed[0].ID); err != nil || !again.Replayed {
		t.Fatal("a retried manager removal", again, err)
	}
	if list, err = f.db.Passkeys(f.ctx, person); err != nil || len(list) != 1 || list[0].Label != "Phone" {
		t.Fatal("the other key must stay", list, err)
	}
	if s, err := f.db.MFAStatusOf(f.ctx, person, ""); err != nil || s.State != "active" {
		t.Fatal("removing one key must leave two-step sign-in on", s, err)
	}
	// Each code step is spent once: the sign-in above used step.
	used := step
	if step = waitForFreshStep(); step <= used {
		step = used + 1
	}
	if _, err = f.db.DisableMFA(f.ctx, viaKey, "turn-off", secure.TOTPCodeForTest(seed, step), key); err != nil {
		t.Fatal("turning off with passkeys", err)
	}
	if list, err = f.db.Passkeys(f.ctx, person); err != nil || len(list) != 0 {
		t.Fatal("passkeys outlived two-step sign-in", list, err)
	}
	e, err = f.db.BeginMFAEnrollment(f.ctx, person, "enroll-2", key, "freightctl")
	if err != nil {
		t.Fatal(err)
	}
	seed = enrollmentSeed(t, e)
	step = waitForFreshStep()
	if _, err = f.db.ConfirmMFAEnrollment(f.ctx, person, "confirm-2", secure.TOTPCodeForTest(seed, step-1), key); err != nil {
		t.Fatal(err)
	}
	session, _, err = signIn(MFAProof{Code: secure.TOTPCodeForTest(seed, step), Key: key})
	if err != nil {
		t.Fatal(err)
	}
	addKey(session, "Travel key")
	if _, err = f.db.ResetMFA(f.ctx, f.scope, "reset-person", account.ID); err != nil {
		t.Fatal("a reset with a passkey", err)
	}
	if list, err = f.db.Passkeys(f.ctx, person); err != nil || len(list) != 0 {
		t.Fatal("passkeys outlived a reset", list, err)
	}
	var events int
	tx, err = f.db.Begin(f.ctx, person)
	if err != nil {
		t.Fatal(err)
	}
	rollbackLater(tx)
	if err = tx.Tx.QueryRow(f.ctx, `SELECT count(*) FROM events WHERE kind='AccountPasskeyChanged'`).Scan(&events); err != nil || events != 9 {
		t.Fatalf("passkey events %d, want 9 (4 registered, 1 used, 4 removed): %v", events, err)
	}
	var byOthers int
	if err = tx.Tx.QueryRow(f.ctx, `SELECT count(*) FROM events WHERE kind='AccountPasskeyChanged' AND actor_id<>$1`, account.ID).Scan(&byOthers); err != nil || byOthers != 2 {
		t.Fatalf("passkey changes by a manager %d, want 2 (one removal, one reset): %v", byOthers, err)
	}
	t.Logf("passkeys: registered, signed in once, refused look-alike, replay, clone counter, other port, credential-only adds; a manager removed one lost key; turned off and reset removed every passkey")
}

package store

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	secure "github.com/ctlplne/freightctl/internal/crypto"
)

// Passkeys and security keys: a second way to pass an account's active
// two-step sign-in (migration 188). Think of a door with a combination
// lock (the authenticator app) that also opens with a key only the person's
// own device can cut: the device keeps the private key, freightctl keeps the
// public key and checks every answer with internal/crypto's WebAuthn
// verifier against a fresh, single-use challenge it issued to that account
// for that purpose. The credential file alone never adds a passkey: only a
// browser session that already passed the second step can.

var (
	ErrPasskeyInput       = errors.New("invalid passkey command")
	ErrPasskeyNeedsMFA    = errors.New("turn two-step sign-in on before adding or using a passkey")
	ErrPasskeyRejected    = errors.New("the passkey's answer was not accepted")
	ErrPasskeyNotFound    = errors.New("no passkey for this account at this address")
	ErrPasskeyLimit       = errors.New("an account may hold at most 10 passkeys")
	ErrPasskeySession     = errors.New("manage passkeys from a browser session that passed two-step sign-in")
	ErrPasskeyUnavailable = errors.New("this server has no passkey origin configured")
	ErrPasskeyChallenges  = errors.New("ten passkey ceremonies are already open for this account; finish one or wait four minutes")
)

const (
	// PasskeyLimit bounds the passkeys one account holds.
	PasskeyLimit = 10
	// passkeyLiveChallenges bounds the unanswered ceremonies one account
	// may have open at once.
	passkeyLiveChallenges = 10
	// passkeyChallengeLife is how long a ceremony may take; the database
	// allows at most five minutes.
	passkeyChallengeLife = 4 * time.Minute
)

// Passkey is one registered authenticator as its account sees it.
type Passkey struct {
	ID             string    `json:"id"`
	Label          string    `json:"label"`
	RPID           string    `json:"rp_id"`
	Algorithm      int       `json:"algorithm"`
	BackupEligible bool      `json:"backup_eligible"`
	CreatedAt      time.Time `json:"created_at"`
	State          string    `json:"state"`
	Revision       int64     `json:"revision"`
	LastOperation  string    `json:"last_operation"`
}

// PasskeyCeremony is what a browser needs for navigator.credentials: the
// challenge and IDs base64url without padding, the relying party ID, and for
// a registration the user handle and name.
type PasskeyCeremony struct {
	Challenge     string   `json:"challenge"`
	RPID          string   `json:"rp_id"`
	UserID        string   `json:"user_id,omitempty"`
	UserName      string   `json:"user_name,omitempty"`
	CredentialIDs []string `json:"credential_ids"`
	TimeoutMS     int      `json:"timeout_ms"`
}

// PasskeyOrigin is the relying party freightctl answers as: the exact page
// origin a person's browser shows, and its host name as the relying party
// ID. It comes from the operator (serve --passkey-origin), never from a
// request.
type PasskeyOrigin struct {
	Origin string
	RPID   string
}

var rpIDPattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$`)

// NewPasskeyOrigin reads an https origin such as https://files.example.com
// or https://localhost:8443. Browsers refuse passkeys on bare IP addresses,
// so a host name is required; no path, query, fragment or user part.
func NewPasskeyOrigin(raw string) (PasskeyOrigin, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Opaque != "" || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.RawFragment != "" {
		return PasskeyOrigin{}, ErrPasskeyInput
	}
	host := u.Hostname()
	if host != strings.ToLower(host) || !rpIDPattern.MatchString(host) || net.ParseIP(host) != nil || strings.Contains(host, "..") {
		return PasskeyOrigin{}, ErrPasskeyInput
	}
	if port := u.Port(); port != "" && (len(port) > 5 || strings.TrimLeft(port, "0123456789") != "" || port[0] == '0') {
		return PasskeyOrigin{}, ErrPasskeyInput
	}
	if strings.HasSuffix(u.Host, ":") {
		return PasskeyOrigin{}, ErrPasskeyInput
	}
	return PasskeyOrigin{Origin: "https://" + u.Host, RPID: host}, nil
}

func (o PasskeyOrigin) valid() bool {
	again, err := NewPasskeyOrigin(o.Origin)
	return err == nil && again == o
}

// Configured says whether a passkey origin was set.
func (o PasskeyOrigin) Configured() bool { return o.valid() }

// PasskeyAttestation is a browser's registration answer.
type PasskeyAttestation struct {
	Label             string
	ClientDataJSON    []byte
	AttestationObject []byte
}

// PasskeyAssertion is a browser's sign-in answer.
type PasskeyAssertion struct {
	CredentialID      []byte
	AuthenticatorData []byte
	ClientDataJSON    []byte
	Signature         []byte
}

// PasskeyResult answers a register or remove command.
type PasskeyResult struct {
	Passkey  Passkey `json:"passkey"`
	Replayed bool    `json:"replayed"`
}

// ValidPasskeyLabel: 1-64 printable characters without surrounding spaces.
func ValidPasskeyLabel(s string) bool {
	if s == "" || strings.TrimSpace(s) != s || !utf8.ValidString(s) || utf8.RuneCountInString(s) > 64 {
		return false
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) {
			return false
		}
	}
	return true
}

type passkeyRow struct {
	Passkey
	actor        string
	credentialID []byte
	publicKey    []byte
	signCount    int64
	aaguid       []byte
	changedBy    string
}

const passkeyColumns = `passkey_id::text,actor_id::text,label,rp_id,algorithm,backup_eligible,created_at,state,revision,operation,credential_id,public_key,sign_count,aaguid,changed_by::text`

func scanPasskey(row pgx.Row) (*passkeyRow, error) {
	var p passkeyRow
	err := row.Scan(&p.ID, &p.actor, &p.Label, &p.RPID, &p.Algorithm, &p.BackupEligible, &p.CreatedAt, &p.State, &p.Revision, &p.LastOperation, &p.credentialID, &p.publicKey, &p.signCount, &p.aaguid, &p.changedBy)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrPasskeyNotFound
	}
	if err != nil {
		return nil, err
	}
	p.CreatedAt = p.CreatedAt.UTC()
	return &p, nil
}

// payload is the exact AccountPasskeyChanged payload migration 188 demands
// (freightctl_passkey_payload): digests of the key material, never the key.
func (p *passkeyRow) payload() map[string]any {
	return map[string]any{"passkey_id": p.ID, "actor_id": p.actor, "credential_id_sha256": secure.Digest(p.credentialID), "public_key_sha256": secure.Digest(p.publicKey),
		"algorithm": p.Algorithm, "rp_id": p.RPID, "label": p.Label, "sign_count": p.signCount, "state": p.State, "operation": p.LastOperation, "revision": p.Revision, "changed_by": p.changedBy}
}

// savePasskey writes p (inserting when insert is set) with its exact event.
func (t *Transaction) savePasskey(ctx context.Context, p *passkeyRow, insert bool) (string, error) {
	p.changedBy = t.Actor
	event, err := t.Append(ctx, "AccountPasskeyChanged", p.ID, p.payload())
	if err != nil {
		return "", err
	}
	if insert {
		_, err = t.Tx.Exec(ctx, `INSERT INTO account_passkeys(tenant_id,partner_id,actor_id,passkey_id,credential_id,public_key,algorithm,aaguid,rp_id,backup_eligible,label,sign_count,state,revision,operation,created_at,changed_by,changed_event_id)
			VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18)`, t.Scope.Tenant, t.Scope.Partner, p.actor, p.ID, p.credentialID, p.publicKey, p.Algorithm, p.aaguid,
			p.RPID, p.BackupEligible, p.Label, p.signCount, p.State, p.Revision, p.LastOperation, p.CreatedAt, p.changedBy, event)
	} else {
		_, err = t.Tx.Exec(ctx, `UPDATE account_passkeys SET sign_count=$2,state=$3,revision=$4,operation=$5,changed_by=$6,changed_event_id=$7 WHERE passkey_id=$1`,
			p.ID, p.signCount, p.State, p.Revision, p.LastOperation, p.changedBy, event)
	}
	return event, err
}

// passkeysOf lists account's active passkeys, only those for rpID when it
// is not empty.
func (t *Transaction) passkeysOf(ctx context.Context, account, rpID string) ([]*passkeyRow, error) {
	rows, err := t.Tx.Query(ctx, `SELECT `+passkeyColumns+` FROM account_passkeys WHERE actor_id=$1 AND state='active' AND ($2='' OR rp_id=$2) ORDER BY created_at,passkey_id`, account, rpID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*passkeyRow
	for rows.Next() {
		p, err := scanPasskey(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// issueChallenge clears this account's expired challenges and records a
// fresh one for purpose, at most passkeyLiveChallenges open at once.
func (t *Transaction) issueChallenge(ctx context.Context, purpose string) ([]byte, error) {
	if _, err := t.Tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, t.Scope.Tenant+":"+t.Scope.Partner+":"+t.Actor+":passkey-challenges"); err != nil {
		return nil, err
	}
	if _, err := t.Tx.Exec(ctx, `DELETE FROM passkey_challenges WHERE actor_id=$1 AND expires_at<=clock_timestamp()`, t.Actor); err != nil {
		return nil, err
	}
	var open int
	if err := t.Tx.QueryRow(ctx, `SELECT count(*) FROM passkey_challenges WHERE actor_id=$1 AND used_at IS NULL`, t.Actor).Scan(&open); err != nil {
		return nil, err
	}
	if open >= passkeyLiveChallenges {
		return nil, ErrPasskeyChallenges
	}
	challenge, err := secure.NewWebAuthnChallenge()
	if err != nil {
		return nil, err
	}
	now, err := t.DatabaseTime(ctx)
	if err != nil {
		return nil, err
	}
	now = now.UTC().Truncate(time.Microsecond)
	if _, err = t.Tx.Exec(ctx, `INSERT INTO passkey_challenges(tenant_id,partner_id,actor_id,challenge_sha256,purpose,created_at,expires_at) VALUES($1,$2,$3,$4,$5,$6,$7)`,
		t.Scope.Tenant, t.Scope.Partner, t.Actor, secure.Digest(challenge), purpose, now, now.Add(passkeyChallengeLife)); err != nil {
		return nil, err
	}
	return challenge, nil
}

// spendChallenge reads the challenge a browser answered (from its client
// data, which the verifier checks again) and spends the matching unspent,
// unexpired challenge this account was issued for purpose.
func (t *Transaction) spendChallenge(ctx context.Context, clientDataJSON []byte, purpose string) ([]byte, error) {
	var cd struct {
		Challenge string `json:"challenge"`
	}
	if len(clientDataJSON) > 4096 || json.Unmarshal(clientDataJSON, &cd) != nil {
		return nil, ErrPasskeyRejected
	}
	challenge, err := base64.RawURLEncoding.DecodeString(cd.Challenge)
	if err != nil || len(challenge) != secure.WebAuthnChallengeBytes {
		return nil, ErrPasskeyRejected
	}
	tag, err := t.Tx.Exec(ctx, `UPDATE passkey_challenges SET used_at=clock_timestamp() WHERE challenge_sha256=$1 AND actor_id=$2 AND purpose=$3 AND used_at IS NULL AND expires_at>clock_timestamp()`,
		secure.Digest(challenge), t.Actor, purpose)
	if err != nil {
		return nil, err
	}
	if tag.RowsAffected() != 1 {
		return nil, ErrPasskeyRejected
	}
	return challenge, nil
}

// requireActiveMFA: passkeys exist only beside an active two-step sign-in.
// lock holds the account's two-step row until commit, so turning it off
// waits for this change (and then removes the new passkey) or this change
// sees it already off.
func (t *Transaction) requireActiveMFA(ctx context.Context, lock bool) error {
	mfa, err := t.mfaRow(ctx, t.Actor, lock)
	if err != nil {
		return err
	}
	if mfa == nil || mfa.State != "active" {
		return ErrPasskeyNeedsMFA
	}
	return nil
}

func idList(rows []*passkeyRow) []string {
	out := []string{}
	for _, p := range rows {
		out = append(out, base64.RawURLEncoding.EncodeToString(p.credentialID))
	}
	return out
}

// passkeyManager opens a transaction for managing the caller's own
// passkeys. It needs a browser session (which already passed the second
// step: Begin refuses a session without it while two-step sign-in is on)
// and takes the account's passkey lock.
func (s *Store) passkeyManager(ctx context.Context, scope Scope, rp PasskeyOrigin) (*Transaction, error) {
	if !rp.valid() {
		return nil, ErrPasskeyUnavailable
	}
	if scope.BrowserSessionID == "" {
		return nil, ErrPasskeySession
	}
	t, err := s.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	if _, err = t.Tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, scope.Tenant+":"+scope.Partner+":"+t.Actor+":passkeys"); err != nil {
		_ = t.Tx.Rollback(ctx)
		return nil, err
	}
	return t, nil
}

// BeginPasskeyRegistration issues a register challenge for the signed-in
// account, which must have two-step sign-in on, and lists its passkeys so
// the browser does not register the same authenticator twice.
func (s *Store) BeginPasskeyRegistration(ctx context.Context, scope Scope, rp PasskeyOrigin) (*PasskeyCeremony, error) {
	t, err := s.passkeyManager(ctx, scope, rp)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	if err = t.requireActiveMFA(ctx, false); err != nil {
		return nil, err
	}
	existing, err := t.passkeysOf(ctx, t.Actor, "")
	if err != nil {
		return nil, err
	}
	if len(existing) >= PasskeyLimit {
		return nil, ErrPasskeyLimit
	}
	challenge, err := t.issueChallenge(ctx, "register")
	if err != nil {
		return nil, err
	}
	// A stable, opaque user handle: authenticators file the credential under
	// it, and it names no person.
	handle, err := hex.DecodeString(secure.Digest([]byte("freightctl-passkey-user.v1\x00" + t.Scope.Tenant + "\x00" + t.Scope.Partner + "\x00" + t.Actor)))
	if err != nil {
		return nil, err
	}
	return &PasskeyCeremony{Challenge: base64.RawURLEncoding.EncodeToString(challenge), RPID: rp.RPID, UserID: base64.RawURLEncoding.EncodeToString(handle),
		UserName: t.Actor, CredentialIDs: idList(existing), TimeoutMS: int(passkeyChallengeLife / time.Millisecond)}, t.Tx.Commit(ctx)
}

// FinishPasskeyRegistration spends the register challenge the answer names,
// verifies the attestation and keeps the new passkey, all in one
// transaction. A retry with the same key and answer returns the original.
func (s *Store) FinishPasskeyRegistration(ctx context.Context, scope Scope, key string, in PasskeyAttestation, rp PasskeyOrigin) (*PasskeyResult, error) {
	if !ValidBrowserOperationKey(key) || !ValidPasskeyLabel(in.Label) || len(in.AttestationObject) == 0 || len(in.ClientDataJSON) == 0 {
		return nil, ErrPasskeyInput
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	t, err := s.passkeyManager(ctx, scope, rp)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	meaning := secure.Digest([]byte("passkey-register.v1\x00" + in.Label + "\x00" + secure.Digest(in.AttestationObject) + "\x00" + secure.Digest(in.ClientDataJSON)))
	if prior, err := t.passkeyReplay(ctx, key, meaning); err != nil || prior != nil {
		if err != nil {
			return nil, err
		}
		return prior, t.Tx.Commit(ctx)
	}
	if err = t.requireActiveMFA(ctx, true); err != nil {
		return nil, err
	}
	existing, err := t.passkeysOf(ctx, t.Actor, "")
	if err != nil {
		return nil, err
	}
	if len(existing) >= PasskeyLimit {
		return nil, ErrPasskeyLimit
	}
	challenge, err := t.spendChallenge(ctx, in.ClientDataJSON, "register")
	if err != nil {
		return nil, err
	}
	cred, err := secure.VerifyWebAuthnRegistration(in.AttestationObject, in.ClientDataJSON, secure.WebAuthnCheck{Challenge: challenge, Origin: rp.Origin, RPID: rp.RPID})
	if err != nil {
		return nil, ErrPasskeyRejected
	}
	for _, e := range existing {
		if string(e.credentialID) == string(cred.ID) {
			return nil, ErrPasskeyRejected
		}
	}
	now, err := t.DatabaseTime(ctx)
	if err != nil {
		return nil, err
	}
	p := &passkeyRow{Passkey: Passkey{ID: secure.NewID(), Label: in.Label, RPID: rp.RPID, Algorithm: cred.Algorithm, BackupEligible: cred.BackupEligible, CreatedAt: now.UTC().Truncate(time.Microsecond),
		State: "active", Revision: 1, LastOperation: "register"}, actor: t.Actor, credentialID: cred.ID, publicKey: cred.PublicKey, signCount: int64(cred.SignCount), aaguid: cred.AAGUID[:]}
	event, err := t.savePasskey(ctx, p, true)
	if err != nil {
		return nil, err
	}
	result := &PasskeyResult{Passkey: p.Passkey}
	if err = t.passkeyReceipt(ctx, key, meaning, p.ID, event, result); err != nil {
		return nil, err
	}
	return result, t.Tx.Commit(ctx)
}

// Passkeys lists the account's own active passkeys.
func (s *Store) Passkeys(ctx context.Context, scope Scope) ([]Passkey, error) {
	t, err := s.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	rows, err := t.passkeysOf(ctx, t.Actor, "")
	if err != nil {
		return nil, err
	}
	out := []Passkey{}
	for _, p := range rows {
		out = append(out, p.Passkey)
	}
	return out, t.Tx.Commit(ctx)
}

// RemovePasskey removes one of the account's own passkeys. Sessions it
// already opened end when they expire, as browser sessions always do.
func (s *Store) RemovePasskey(ctx context.Context, scope Scope, key, id string, rp PasskeyOrigin) (*PasskeyResult, error) {
	if !ValidBrowserOperationKey(key) || !ValidID(id) {
		return nil, ErrPasskeyInput
	}
	t, err := s.passkeyManager(ctx, scope, rp)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	meaning := secure.Digest([]byte("passkey-remove.v1\x00" + strings.ToLower(id)))
	if prior, err := t.passkeyReplay(ctx, key, meaning); err != nil || prior != nil {
		if err != nil {
			return nil, err
		}
		return prior, t.Tx.Commit(ctx)
	}
	p, err := scanPasskey(t.Tx.QueryRow(ctx, `SELECT `+passkeyColumns+` FROM account_passkeys WHERE passkey_id=$1 AND actor_id=$2 AND state='active' FOR UPDATE`, id, t.Actor))
	if err != nil {
		return nil, err
	}
	event, err := t.removePasskey(ctx, p)
	if err != nil {
		return nil, err
	}
	result := &PasskeyResult{Passkey: p.Passkey}
	if err = t.passkeyReceipt(ctx, key, meaning, p.ID, event, result); err != nil {
		return nil, err
	}
	return result, t.Tx.Commit(ctx)
}

// AccountPasskeys lists another account's active passkeys for a root
// account manager (root admin with accounts_manage): names, addresses and
// dates, never key material.
func (s *Store) AccountPasskeys(ctx context.Context, scope Scope, account string) ([]Passkey, error) {
	if !ValidID(account) {
		return nil, ErrPasskeyInput
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	t, err := s.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	if err = t.requireAccountManagerOf(ctx, account); err != nil {
		return nil, err
	}
	rows, err := t.passkeysOf(ctx, account, "")
	if err != nil {
		return nil, err
	}
	out := []Passkey{}
	for _, p := range rows {
		out = append(out, p.Passkey)
	}
	return out, t.Tx.Commit(ctx)
}

// RemoveAccountPasskey is the administrator's path for a person who lost
// one key but keeps the others or the app: a root account manager removes
// that one key of another account, and the rest of their two-step sign-in
// stays as it is. Nobody removes their own this way (they have their own
// route). PostgreSQL checks the manager again (migration 188).
func (s *Store) RemoveAccountPasskey(ctx context.Context, scope Scope, key, account, id string) (*PasskeyResult, error) {
	if !ValidBrowserOperationKey(key) || !ValidID(account) || !ValidID(id) {
		return nil, ErrPasskeyInput
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	t, err := s.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	if err = t.requireAccountManagerOf(ctx, account); err != nil {
		return nil, err
	}
	if account == t.Actor {
		return nil, ErrForbidden
	}
	if _, err = t.Tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, scope.Tenant+":"+scope.Partner+":"+account+":passkeys"); err != nil {
		return nil, err
	}
	meaning := secure.Digest([]byte("passkey-remove-account.v1\x00" + strings.ToLower(account) + "\x00" + strings.ToLower(id)))
	if prior, err := t.passkeyReplay(ctx, key, meaning); err != nil || prior != nil {
		if err != nil {
			return nil, err
		}
		return prior, t.Tx.Commit(ctx)
	}
	p, err := scanPasskey(t.Tx.QueryRow(ctx, `SELECT `+passkeyColumns+` FROM account_passkeys WHERE passkey_id=$1 AND actor_id=$2 AND state='active' FOR UPDATE`, id, account))
	if err != nil {
		return nil, err
	}
	if err = t.Reauthorize(ctx); err != nil {
		return nil, err
	}
	event, err := t.removePasskey(ctx, p)
	if err != nil {
		return nil, err
	}
	result := &PasskeyResult{Passkey: p.Passkey}
	if err = t.passkeyReceipt(ctx, key, meaning, p.ID, event, result); err != nil {
		return nil, err
	}
	return result, t.Tx.Commit(ctx)
}

// requireAccountManagerOf: a root admin with accounts_manage, naming an
// existing account of this partner.
func (t *Transaction) requireAccountManagerOf(ctx context.Context, account string) error {
	if err := t.requireRoot("admin", "accounts_manage"); err != nil {
		return err
	}
	var exists bool
	if err := t.Tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM credentials WHERE actor_id=$1)`, account).Scan(&exists); err != nil {
		return err
	}
	if !exists {
		return ErrNotFound
	}
	return nil
}

func (t *Transaction) removePasskey(ctx context.Context, p *passkeyRow) (string, error) {
	p.State, p.LastOperation, p.Revision = "removed", "remove", p.Revision+1
	return t.savePasskey(ctx, p, false)
}

// removeAllPasskeys removes every active passkey of account, for turning
// two-step sign-in off (migration 188 refuses to commit one left behind).
func (t *Transaction) removeAllPasskeys(ctx context.Context, account string) (int, error) {
	rows, err := t.passkeysOf(ctx, account, "")
	if err != nil {
		return 0, err
	}
	for _, p := range rows {
		if _, err = t.removePasskey(ctx, p); err != nil {
			return 0, err
		}
	}
	return len(rows), nil
}

// BeginPasskeySignIn issues a sign-in challenge for the account the
// credential names, which must have two-step sign-in on and a passkey for
// this address, and lists the passkeys it may answer with. Like creating a
// session, it takes the account credential, not a session.
func (s *Store) BeginPasskeySignIn(ctx context.Context, scope Scope, rp PasskeyOrigin) (*PasskeyCeremony, error) {
	if !rp.valid() {
		return nil, ErrPasskeyUnavailable
	}
	if scope.BrowserSessionID != "" || scope.BrowserSessionHash != "" {
		return nil, ErrPasskeyInput
	}
	t, err := s.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	if err = t.requireActiveMFA(ctx, false); err != nil {
		return nil, err
	}
	existing, err := t.passkeysOf(ctx, t.Actor, rp.RPID)
	if err != nil {
		return nil, err
	}
	if len(existing) == 0 {
		return nil, ErrPasskeyNotFound
	}
	challenge, err := t.issueChallenge(ctx, "sign_in")
	if err != nil {
		return nil, err
	}
	return &PasskeyCeremony{Challenge: base64.RawURLEncoding.EncodeToString(challenge), RPID: rp.RPID, CredentialIDs: idList(existing),
		TimeoutMS: int(passkeyChallengeLife / time.Millisecond)}, t.Tx.Commit(ctx)
}

// usePasskey spends a sign-in challenge, verifies the assertion against the
// named passkey and records its use with the new counter; the returned event
// is the proof a browser session names. A wrong answer is not counted
// against the code lock: a signature cannot be guessed.
func (t *Transaction) usePasskey(ctx context.Context, a *PasskeyAssertion, rp PasskeyOrigin) (string, error) {
	if !rp.valid() {
		return "", ErrPasskeyUnavailable
	}
	if a == nil || len(a.CredentialID) == 0 || len(a.CredentialID) > secure.WebAuthnMaxCredentialID {
		return "", ErrPasskeyRejected
	}
	p, err := scanPasskey(t.Tx.QueryRow(ctx, `SELECT `+passkeyColumns+` FROM account_passkeys WHERE actor_id=$1 AND credential_id=$2 AND rp_id=$3 AND state='active' FOR UPDATE`, t.Actor, a.CredentialID, rp.RPID))
	if err != nil {
		if errors.Is(err, ErrPasskeyNotFound) {
			return "", ErrPasskeyRejected
		}
		return "", err
	}
	challenge, err := t.spendChallenge(ctx, a.ClientDataJSON, "sign_in")
	if err != nil {
		return "", err
	}
	count, err := secure.VerifyWebAuthnAssertion(&secure.WebAuthnCredential{ID: p.credentialID, PublicKey: p.publicKey, Algorithm: p.Algorithm, SignCount: uint32(p.signCount), BackupEligible: p.BackupEligible},
		a.AuthenticatorData, a.ClientDataJSON, a.Signature, secure.WebAuthnCheck{Challenge: challenge, Origin: rp.Origin, RPID: rp.RPID})
	if err != nil {
		return "", ErrPasskeyRejected
	}
	p.signCount, p.LastOperation, p.Revision = int64(count), "use", p.Revision+1
	return t.savePasskey(ctx, p, false)
}

func (t *Transaction) passkeyReplay(ctx context.Context, key, meaning string) (*PasskeyResult, error) {
	var prior string
	var result []byte
	err := t.Tx.QueryRow(ctx, `SELECT request_hash,result FROM passkey_commands WHERE actor_id=$1 AND request_key=$2`, t.Actor, key).Scan(&prior, &result)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if prior != meaning {
		return nil, ErrConflict
	}
	var r PasskeyResult
	if json.Unmarshal(result, &r) != nil {
		return nil, ErrIsolation
	}
	r.Replayed = true
	return &r, nil
}

func (t *Transaction) passkeyReceipt(ctx context.Context, key, meaning, passkey, event string, result *PasskeyResult) error {
	b, err := json.Marshal(result)
	if err != nil {
		return err
	}
	_, err = t.Tx.Exec(ctx, `INSERT INTO passkey_commands(tenant_id,partner_id,actor_id,request_key,request_hash,passkey_id,event_id,result) VALUES($1,$2,$3,$4,$5,$6,$7,$8)`,
		t.Scope.Tenant, t.Scope.Partner, t.Actor, key, meaning, passkey, event, b)
	return err
}

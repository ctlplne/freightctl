package store

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"strings"
	"time"
	"unicode"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// SSH keys (migration 215): the public keys with which an account signs in over
// SFTP. The private key never leaves its owner's machine.
//
// ELI5: a public key is a lock that somebody hands in, and only they have the key
// that fits. People hand in locks for their own door. A manager of accounts may do
// it for others, as long as that door leads nowhere they may not go themselves.

// MaxSSHKeys is how many keys an account may keep at once.
const MaxSSHKeys = 50

var (
	ErrSSHKeyInput = errors.New("an SSH key needs a label of 1 to 128 UTF-8 bytes of printable text and a public key")
	// ErrSSHKeyTaken says that this key was registered in the workspace before, for
	// this or another account. A removed key stays removed: whoever removed it may
	// have had a reason that the next person does not know.
	ErrSSHKeyTaken = errors.New("this SSH key was registered here before; use a new one")
	ErrSSHKeyLimit = errors.New("the account keeps as many SSH keys as it may")
)

// SSHKey is one registered public key.
type SSHKey struct {
	ID        string `json:"key_id"`
	AccountID string `json:"account_id"`
	Label     string `json:"label"`
	// Algorithm is the name that SSH has for this kind of key.
	Algorithm   string `json:"algorithm"`
	Fingerprint string `json:"fingerprint"`
	// AddedBy and AddedAt are empty for a key from before schema 215.
	AddedBy    *string    `json:"added_by"`
	AddedAt    *time.Time `json:"added_at"`
	LastUsedAt *time.Time `json:"last_used_at"`
	Removed    bool       `json:"removed"`
	EventID    string     `json:"changed_event_id"`
}

// SSHKeyCommand adds a key to Account, or to the caller's own account if that is
// empty.
type SSHKeyCommand struct {
	Account, Label string
	Public         secure.SSHPublic
}

type SSHKeyResult struct {
	Key      SSHKey `json:"key"`
	Replayed bool   `json:"replayed"`
}

// SSHAccess is how an account signs in over SFTP: its user name, its short name if
// it has one, and its keys.
type SSHAccess struct {
	AccountID string    `json:"account_id"`
	Username  string    `json:"ssh_username"`
	LoginName *string   `json:"login_name"`
	Keys      []SSHKey  `json:"keys"`
	MostKeys  int       `json:"most_keys"`
	At        time.Time `json:"observed_at"`
}

const sshKeyColumns = `key_id::text,actor_id::text,label,public_wire,fingerprint,enrolled_by::text,enrolled_at,last_used_at,revoked_at IS NOT NULL,changed_event_id::text`

func scanSSHKey(row pgx.Row) (*SSHKey, []byte, error) {
	k, wire := &SSHKey{}, []byte{}
	err := row.Scan(&k.ID, &k.AccountID, &k.Label, &wire, &k.Fingerprint, &k.AddedBy, &k.AddedAt, &k.LastUsedAt, &k.Removed, &k.EventID)
	if err != nil {
		return nil, nil, err
	}
	for _, at := range []**time.Time{&k.AddedAt, &k.LastUsedAt} {
		if *at != nil {
			utc := (*at).UTC()
			*at = &utc
		}
	}
	// The wire format of a public key begins with the name of its algorithm.
	if len(wire) >= 4 {
		if n := binary.BigEndian.Uint32(wire); n <= 64 && len(wire) >= 4+int(n) {
			k.Algorithm = string(wire[4 : 4+n])
		}
	}
	return k, wire, nil
}

// keysOf says whose keys the caller may look after: their own, and those of an
// account whose every right they have themselves, if they manage accounts.
// PostgreSQL asks the same of every change (freightctl_may_keep_keys).
func (t *Transaction) keysOf(ctx context.Context, account string) (string, error) {
	if account == "" || account == t.Actor {
		return t.Actor, nil
	}
	if !ValidID(account) {
		return "", ErrNotFound
	}
	if err := t.requireAccountManager(); err != nil {
		return "", err
	}
	var live, may bool
	err := t.Tx.QueryRow(ctx, `SELECT revoked_at IS NULL,freightctl_may_keep_keys(tenant_id,partner_id,actor_id) FROM credentials WHERE actor_id=$1`, account).Scan(&live, &may)
	switch {
	case errors.Is(err, pgx.ErrNoRows) || err == nil && !live:
		return "", ErrNotFound
	case err != nil:
		return "", err
	case !may:
		return "", ErrForbidden
	}
	return account, nil
}

// SSHKeys says how an account signs in over SFTP.
func (s *Store) SSHKeys(ctx context.Context, scope Scope, account string) (*SSHAccess, error) {
	t, err := s.beginAuthenticated(ctx, scope, pgx.TxOptions{}, accountsShared)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	if account, err = t.keysOf(ctx, account); err != nil {
		return nil, err
	}
	a := &SSHAccess{AccountID: account, Username: scope.Tenant + "." + scope.Partner + "." + account, Keys: []SSHKey{}, MostKeys: MaxSSHKeys}
	if err = t.Tx.QueryRow(ctx, `SELECT (SELECT alias FROM sftp_login_aliases WHERE actor_id=$1),clock_timestamp()`, account).Scan(&a.LoginName, &a.At); err != nil {
		return nil, err
	}
	a.At = a.At.UTC()
	rows, err := t.Tx.Query(ctx, `SELECT `+sshKeyColumns+` FROM ssh_keys WHERE actor_id=$1 AND revoked_at IS NULL ORDER BY enrolled_at NULLS FIRST,key_id`, account)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		k, _, err := scanSSHKey(rows)
		if err != nil {
			return nil, err
		}
		a.Keys = append(a.Keys, *k)
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	return a, t.Tx.Commit(ctx)
}

func (t *Transaction) sshKeyEvent(ctx context.Context, kind string, k *SSHKey, wire []byte) (string, error) {
	about := map[string]string{"actor_id": k.AccountID, "fingerprint": k.Fingerprint, "public_sha256": secure.Digest(wire)}
	if kind == "SSHKeyEnrolled" {
		about["label"] = k.Label
	}
	return t.Append(ctx, kind, k.ID, about)
}

// Serialize changes before locking any key row. Two requests can name
// different keys but use the same operation ID. The shared account lock
// keeps both the manager and the target account stable until commit.
func (t *Transaction) lockSSHKeys(ctx context.Context, requestKey string) error {
	if requestKey != "" && !ValidBrowserOperationKey(requestKey) {
		return ErrSSHKeyInput
	}
	_, err := t.Tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, t.Scope.Tenant+":"+t.Scope.Partner+":ssh-keys")
	return err
}

// The original event tells us whether this was an enrollment or a removal.
// A historical enrollment receipt never makes a removed key usable again.
func (t *Transaction) sshKeyReplay(ctx context.Context, requestKey, meaning string) (*SSHKeyResult, error) {
	if requestKey == "" {
		return nil, nil
	}
	var prior string
	err := t.Tx.QueryRow(ctx, `SELECT request_hash FROM ssh_key_commands WHERE actor_id=$1 AND request_key=$2`, t.Actor, requestKey).Scan(&prior)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if prior != meaning {
		return nil, ErrConflict
	}
	k, _, err := scanSSHKey(t.Tx.QueryRow(ctx, `SELECT k.key_id::text,k.actor_id::text,k.label,k.public_wire,k.fingerprint,
		k.enrolled_by::text,k.enrolled_at,r.last_used_at,e.kind='SSHKeyRevoked',r.event_id::text
		FROM ssh_key_commands r JOIN ssh_keys k USING(tenant_id,partner_id,key_id)
		JOIN events e ON (e.tenant_id,e.partner_id,e.event_id,e.resource_id)=(r.tenant_id,r.partner_id,r.event_id,r.key_id)
		WHERE r.actor_id=$1 AND r.request_key=$2 AND e.kind IN ('SSHKeyEnrolled','SSHKeyRevoked')`, t.Actor, requestKey))
	if err != nil {
		return nil, err
	}
	return t.finishSSHKey(ctx, "", "", k, true)
}

func (t *Transaction) finishSSHKey(ctx context.Context, requestKey, meaning string, k *SSHKey, known bool) (*SSHKeyResult, error) {
	// The original local CLI and imports can still ask for the current
	// registration by fingerprint without supplying an operation ID.
	if requestKey != "" {
		_, err := t.Tx.Exec(ctx, `INSERT INTO ssh_key_commands(tenant_id,partner_id,actor_id,request_key,request_hash,key_id,event_id,last_used_at)
			VALUES($1,$2,$3,$4,$5,$6,$7,$8)`, t.Scope.Tenant, t.Scope.Partner, t.Actor, requestKey, meaning, k.ID, k.EventID, k.LastUsedAt)
		if err != nil {
			return nil, err
		}
	}
	if err := t.Reauthorize(ctx); err != nil {
		return nil, err
	}
	return &SSHKeyResult{Key: *k, Replayed: known}, t.Tx.Commit(ctx)
}

// AddSSHKey registers a public key. Adding the same key to the same account again
// changes nothing and answers with the key as it is.
func (s *Store) AddSSHKey(ctx context.Context, scope Scope, requestKey string, c SSHKeyCommand) (*SSHKeyResult, error) {
	c.Label = strings.TrimSpace(c.Label)
	if c.Label == "" || len(c.Label) > 128 || strings.ContainsFunc(c.Label, func(r rune) bool { return r == unicode.ReplacementChar || unicode.IsControl(r) }) {
		return nil, ErrSSHKeyInput
	}
	public, err := secure.ValidateSSHPublic(c.Public)
	if err != nil {
		return nil, ErrSSHKeyInput
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	t, err := s.beginAuthenticated(ctx, scope, pgx.TxOptions{}, accountsShared)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	account, err := t.keysOf(ctx, c.Account)
	if err != nil {
		return nil, err
	}
	if err = t.lockSSHKeys(ctx, requestKey); err != nil {
		return nil, err
	}
	input, _ := json.Marshal([]string{"add", account, c.Label, public.Fingerprint})
	meaning := secure.Digest(input)
	if replay, err := t.sshKeyReplay(ctx, requestKey, meaning); err != nil || replay != nil {
		return replay, err
	}
	known, wire, err := scanSSHKey(t.Tx.QueryRow(ctx, `SELECT `+sshKeyColumns+` FROM ssh_keys WHERE fingerprint=$1 FOR SHARE`, public.Fingerprint))
	if err == nil {
		if known.AccountID != account || known.Removed || !bytes.Equal(wire, public.Wire) {
			return nil, ErrSSHKeyTaken
		}
		return t.finishSSHKey(ctx, requestKey, meaning, known, true)
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}
	k := &SSHKey{ID: secure.NewID(), AccountID: account, Label: c.Label, Fingerprint: public.Fingerprint}
	if k.EventID, err = t.sshKeyEvent(ctx, "SSHKeyEnrolled", k, public.Wire); err != nil {
		return nil, err
	}
	saved, _, err := scanSSHKey(t.Tx.QueryRow(ctx, `INSERT INTO ssh_keys(tenant_id,partner_id,key_id,actor_id,fingerprint,public_wire,changed_event_id,label,enrolled_by,enrolled_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,clock_timestamp()) RETURNING `+sshKeyColumns,
		scope.Tenant, scope.Partner, k.ID, account, k.Fingerprint, public.Wire, k.EventID, k.Label, t.Actor))
	if err != nil {
		return nil, sshKeyError(err)
	}
	return t.finishSSHKey(ctx, requestKey, meaning, saved, false)
}

// RemoveSSHKey ends a key at once and for good. Sessions that it opened end with
// their next request.
func (s *Store) RemoveSSHKey(ctx context.Context, scope Scope, requestKey, id string) (*SSHKeyResult, error) {
	if !ValidID(id) {
		return nil, ErrNotFound
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	t, err := s.beginAuthenticated(ctx, scope, pgx.TxOptions{}, accountsShared)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	if err = t.lockSSHKeys(ctx, requestKey); err != nil {
		return nil, err
	}
	k, wire, err := scanSSHKey(t.Tx.QueryRow(ctx, `SELECT `+sshKeyColumns+` FROM ssh_keys WHERE key_id=$1 FOR UPDATE`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if _, err = t.keysOf(ctx, k.AccountID); err != nil {
		if errors.Is(err, ErrForbidden) && t.requireAccountManager() != nil {
			err = ErrNotFound // nobody learns here whose keys there are
		}
		return nil, err
	}
	meaning := secure.Digest([]byte("remove:" + id))
	if replay, err := t.sshKeyReplay(ctx, requestKey, meaning); err != nil || replay != nil {
		return replay, err
	}
	if k.Removed {
		return t.finishSSHKey(ctx, requestKey, meaning, k, true)
	}
	event, err := t.sshKeyEvent(ctx, "SSHKeyRevoked", k, wire)
	if err != nil {
		return nil, err
	}
	saved, _, err := scanSSHKey(t.Tx.QueryRow(ctx, `UPDATE ssh_keys SET revoked_at=clock_timestamp(),changed_event_id=$1 WHERE key_id=$2 RETURNING `+sshKeyColumns, event, id))
	if err != nil {
		return nil, sshKeyError(err)
	}
	return t.finishSSHKey(ctx, requestKey, meaning, saved, false)
}

func sshKeyError(err error) error {
	var pe *pgconn.PgError
	if errors.As(err, &pe) {
		switch pe.Code {
		case "23505":
			return ErrSSHKeyTaken
		case "54000":
			return ErrSSHKeyLimit
		case "42501":
			return ErrForbidden
		}
	}
	return err
}

// AllowSSHKey selects an active registered public key. A client only offers it
// here. That it has the private key is verified by internal/crypto's SSH handshake
// afterwards, before a protocol session can use it, so an offer is no use of the
// key or the account.
func (s *Store) AllowSSHKey(ctx context.Context, username string, public secure.SSHPublic) (secure.SSHPrincipal, error) {
	parts := strings.Split(username, ".")
	if len(parts) != 3 || !ValidID(parts[0]) || !ValidID(parts[1]) || !ValidID(parts[2]) {
		return secure.SSHPrincipal{}, ErrUnauthorized
	}
	validated, err := secure.ValidateSSHPublic(public)
	if err != nil {
		return secure.SSHPrincipal{}, ErrUnauthorized
	}
	scope := Scope{Tenant: parts[0], Partner: parts[1], Actor: parts[2], SSHKeyFingerprint: validated.Fingerprint, SSHKeyOffered: true}
	t, err := s.Begin(ctx, scope)
	if err != nil {
		return secure.SSHPrincipal{}, err
	}
	defer t.Tx.Rollback(ctx)
	var exact bool
	err = t.Tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM ssh_keys WHERE actor_id=$1 AND fingerprint=$2 AND public_wire=$3 AND revoked_at IS NULL)`, t.Actor, validated.Fingerprint, validated.Wire).Scan(&exact)
	if err != nil {
		return secure.SSHPrincipal{}, err
	}
	if !exact {
		return secure.SSHPrincipal{}, ErrUnauthorized
	}
	principal := secure.SSHPrincipal{Tenant: scope.Tenant, Partner: scope.Partner, Actor: t.Actor, Fingerprint: validated.Fingerprint, AuthorityRevision: t.AuthorityRevision}
	if err = t.Reauthorize(ctx); err != nil {
		return secure.SSHPrincipal{}, err
	}
	if err = t.Tx.Commit(ctx); err != nil {
		return secure.SSHPrincipal{}, err
	}
	return principal, nil
}

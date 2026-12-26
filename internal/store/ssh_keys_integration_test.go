//go:build integration

package store

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
)

func sshPublic(t *testing.T) secure.SSHPublic {
	t.Helper()
	private := filepath.Join(t.TempDir(), "key")
	if err := secure.GenerateSSHHostIdentity(private, private+".pub"); err != nil {
		t.Fatal(err)
	}
	public, err := secure.ReadSSHPublic(private + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	return public
}

// account makes an account with these rights and says how it signs in.
func (f *browserFixture) account(t *testing.T, label string, permissions ...string) (Scope, string) {
	t.Helper()
	c := AccountCommand{Operation: "create", ID: secure.NewID(), CredentialHash: secure.Digest([]byte(label)), Policy: &AccountPolicy{Label: label, Root: "/", Permissions: permissions}}
	if _, err := f.db.ChangeAccount(f.ctx, f.scope, "make-"+c.ID, c); err != nil {
		t.Fatal(label, err)
	}
	return Scope{Tenant: f.scope.Tenant, Partner: f.scope.Partner, TokenHash: c.CredentialHash}, c.ID
}

// Anna adds a key to her own account, signs in with it, and removes it. A manager
// looks after her keys as well, but not after those of an account that may do more
// than the manager.
func TestPeopleAndManagersLookAfterSSHKeys(t *testing.T) {
	f := newBrowserFixture(t)
	anna, annas := f.account(t, "Anna", "list", "read", "write")
	manager, managers := f.account(t, "Manager", "accounts_manage", "admin", "list", "read", "write")
	_, strong := f.account(t, "Stronger", "deliver", "read")
	_, operators := f.account(t, "Worker", "operate")
	laptop, server := sshPublic(t), sshPublic(t)

	added, err := f.db.AddSSHKey(f.ctx, anna, "", SSHKeyCommand{Label: " Anna's laptop ", Public: laptop})
	if err != nil {
		t.Fatal(err)
	}
	k := added.Key
	if added.Replayed || k.AccountID != annas || k.Label != "Anna's laptop" || k.Algorithm != "ssh-ed25519" || k.Fingerprint != laptop.Fingerprint || k.AddedBy == nil || *k.AddedBy != annas || k.AddedAt == nil || k.LastUsedAt != nil || k.Removed {
		t.Fatalf("%+v", added)
	}
	if again, err := f.db.AddSSHKey(f.ctx, anna, "", SSHKeyCommand{Label: "Another name", Public: laptop}); err != nil || !again.Replayed || again.Key.ID != k.ID || again.Key.Label != k.Label {
		t.Fatalf("the same key again: %+v %v", again, err)
	}
	access, err := f.db.SSHKeys(f.ctx, anna, "")
	if err != nil || access.AccountID != annas || access.Username != f.scope.Tenant+"."+f.scope.Partner+"."+annas || access.LoginName != nil || len(access.Keys) != 1 || access.Keys[0].ID != k.ID {
		t.Fatalf("%+v %v", access, err)
	}

	// A client offers the key. That proves nothing, and is no use of it. The session
	// that follows is one, and it is noted once an hour.
	username := access.Username
	principal, err := f.db.AllowSSHKey(f.ctx, username, laptop)
	if err != nil || principal.Actor != annas {
		t.Fatal(principal, err)
	}
	used := func() *time.Time {
		t.Helper()
		a, err := f.db.SSHKeys(f.ctx, manager, annas)
		if err != nil || len(a.Keys) == 0 {
			t.Fatal(a, err)
		}
		return a.Keys[0].LastUsedAt
	}
	if at := used(); at != nil {
		t.Fatal("an offered key counts as used", at)
	}
	session := Scope{Tenant: f.scope.Tenant, Partner: f.scope.Partner, Actor: annas, SSHKeyFingerprint: laptop.Fingerprint, AuthorityRevision: principal.AuthorityRevision}
	open := func() error {
		tx, err := f.db.Begin(f.ctx, session)
		if err == nil {
			tx.Tx.Rollback(f.ctx)
		}
		return err
	}
	if err = open(); err != nil {
		t.Fatal(err)
	}
	first := used()
	if first == nil || time.Since(*first) > time.Minute {
		t.Fatal("the session is no use of the key", first)
	}
	if err = open(); err != nil {
		t.Fatal(err)
	}
	if again := used(); !again.Equal(*first) {
		t.Fatal("it is noted at each request", first, again)
	}

	// The manager adds one for Anna, and one for the worker, whose only right every
	// manager may give. Not for somebody who may do more, nor for a stranger.
	if r, err := f.db.AddSSHKey(f.ctx, manager, "", SSHKeyCommand{Account: annas, Label: "Anna's server", Public: server}); err != nil || *r.Key.AddedBy != managers {
		t.Fatal(r, err)
	}
	if _, err = f.db.AddSSHKey(f.ctx, manager, "", SSHKeyCommand{Account: operators, Label: "Worker", Public: sshPublic(t)}); err != nil {
		t.Fatal(err)
	}
	for who, c := range map[string]struct {
		scope   Scope
		account string
		want    error
	}{"a manager for somebody who may do more": {manager, strong, ErrForbidden}, "a manager for nobody": {manager, secure.NewID(), ErrNotFound}, "a manager for a word": {manager, "anna", ErrNotFound}, "Anna for the manager": {anna, managers, ErrForbidden}} {
		if _, err = f.db.AddSSHKey(f.ctx, c.scope, "", SSHKeyCommand{Account: c.account, Label: "No", Public: sshPublic(t)}); !errors.Is(err, c.want) {
			t.Errorf("%s adds a key: %v", who, err)
		}
		if _, err = f.db.SSHKeys(f.ctx, c.scope, c.account); !errors.Is(err, c.want) {
			t.Errorf("%s sees the keys: %v", who, err)
		}
	}
	for what, c := range map[string]SSHKeyCommand{"no label": {Public: sshPublic(t)}, "a label of two lines": {Label: "a\nb", Public: sshPublic(t)}, "no key": {Label: "a"}} {
		if _, err = f.db.AddSSHKey(f.ctx, anna, "", c); !errors.Is(err, ErrSSHKeyInput) {
			t.Errorf("%s: %v", what, err)
		}
	}

	// A key belongs to one account, and a removed one never comes back.
	if _, err = f.db.AddSSHKey(f.ctx, manager, "", SSHKeyCommand{Label: "Mine now", Public: laptop}); !errors.Is(err, ErrSSHKeyTaken) {
		t.Fatal("one key for two accounts:", err)
	}
	if _, err = f.db.RemoveSSHKey(f.ctx, f.accountOnly(t), "", k.ID); !errors.Is(err, ErrNotFound) {
		t.Fatal("a stranger removes Anna's key:", err)
	}
	removed, err := f.db.RemoveSSHKey(f.ctx, anna, "", k.ID)
	if err != nil || removed.Replayed || !removed.Key.Removed {
		t.Fatalf("%+v %v", removed, err)
	}
	if again, err := f.db.RemoveSSHKey(f.ctx, manager, "", k.ID); err != nil || !again.Replayed {
		t.Fatalf("%+v %v", again, err)
	}
	if _, err = f.db.AllowSSHKey(f.ctx, username, laptop); !errors.Is(err, ErrUnauthorized) {
		t.Fatal("a removed key opens a session:", err)
	}
	if err = open(); !errors.Is(err, ErrUnauthorized) {
		t.Fatal("a session outlasts its key:", err)
	}
	if _, err = f.db.AddSSHKey(f.ctx, anna, "", SSHKeyCommand{Label: "Back again", Public: laptop}); !errors.Is(err, ErrSSHKeyTaken) {
		t.Fatal("a removed key comes back:", err)
	}
	if access, err = f.db.SSHKeys(f.ctx, anna, annas); err != nil || len(access.Keys) != 1 || access.Keys[0].Label != "Anna's server" {
		t.Fatalf("%+v %v", access, err)
	}
	for len(access.Keys) < MaxSSHKeys {
		r, err := f.db.AddSSHKey(f.ctx, anna, "", SSHKeyCommand{Label: "One of many", Public: sshPublic(t)})
		if err != nil {
			t.Fatal(len(access.Keys), err)
		}
		access.Keys = append(access.Keys, r.Key)
	}
	if _, err = f.db.AddSSHKey(f.ctx, anna, "", SSHKeyCommand{Label: "One too many", Public: sshPublic(t)}); !errors.Is(err, ErrSSHKeyLimit) {
		t.Fatal("one key too many:", err)
	}
}

// accountOnly is an account that manages nothing.
func (f *browserFixture) accountOnly(t *testing.T) Scope {
	t.Helper()
	scope, _ := f.account(t, "Stranger", "read")
	return scope
}

// Something writes past the program. PostgreSQL holds the same rules.
func TestPostgreSQLGuardsSSHKeys(t *testing.T) {
	f := newBrowserFixture(t)
	anna, annas := f.account(t, "Anna", "read")
	manager, managers := f.account(t, "Manager", "accounts_manage", "admin", "read")
	_, strong := f.account(t, "Stronger", "deliver", "read")
	colleague, _ := f.account(t, "Colleague with the same rights", "read")
	existing, err := f.db.AddSSHKey(f.ctx, anna, "", SSHKeyCommand{Label: "Anna's", Public: sshPublic(t)})
	if err != nil {
		t.Fatal(err)
	}
	type row struct {
		account, fingerprint, label, by string
		public                          secure.SSHPublic
		event                           map[string]string
		at                              string
	}
	insert := func(scope Scope, change func(*row)) error {
		t.Helper()
		tx, err := f.db.Begin(f.ctx, scope)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Tx.Rollback(f.ctx)
		public := sshPublic(t)
		r := row{account: tx.Actor, fingerprint: public.Fingerprint, label: "Written", by: tx.Actor, public: public, at: "clock_timestamp()"}
		change(&r)
		if r.event == nil {
			r.event = map[string]string{"actor_id": r.account, "fingerprint": r.fingerprint, "public_sha256": secure.Digest(r.public.Wire), "label": r.label}
		}
		id := secure.NewID()
		event, err := tx.Append(f.ctx, "SSHKeyEnrolled", id, r.event)
		if err != nil {
			t.Fatal(err)
		}
		_, err = tx.Tx.Exec(f.ctx, `INSERT INTO ssh_keys(tenant_id,partner_id,key_id,actor_id,fingerprint,public_wire,changed_event_id,label,enrolled_by,enrolled_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,`+r.at+`)`, scope.Tenant, scope.Partner, id, r.account, r.fingerprint, r.public.Wire, event, r.label, r.by)
		return err
	}
	if err = insert(anna, func(*row) {}); err != nil {
		t.Fatal("an honest row:", err)
	}
	if err = insert(manager, func(r *row) { r.account = annas }); err != nil {
		t.Fatal("an honest row of a manager:", err)
	}
	for what, c := range map[string]struct {
		scope  Scope
		change func(*row)
		want   string
	}{
		"for an account that may do more": {manager, func(r *row) { r.account = strong }, "for its owner, or a manager"},
		"for a colleague":                 {colleague, func(r *row) { r.account = annas }, "for its owner, or a manager"},
		"for the manager":                 {anna, func(r *row) { r.account = managers }, "for its owner, or a manager"},
		"with the fingerprint of another": {anna, func(r *row) { r.fingerprint = existing.Key.Fingerprint }, "belongs to another SSH key"},
		"in the name of another":          {manager, func(r *row) { r.by = annas }, "says who added it"},
		"without a name":                  {anna, func(r *row) { r.label = "" }, "says who added it"},
		"with a date of yesterday":        {anna, func(r *row) { r.at = "clock_timestamp()-interval '1 day'" }, "says who added it"},
		"with an event about another name": {anna, func(r *row) {
			r.event = map[string]string{"actor_id": r.account, "fingerprint": r.fingerprint, "public_sha256": secure.Digest(r.public.Wire), "label": "Other"}
		}, "exact journal event"},
	} {
		if err = insert(c.scope, c.change); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("a key %s: %v", what, err)
		}
	}
	for what, c := range map[string]struct{ set, want string }{
		"moves to another account":    {`actor_id='` + managers + `'`, "permission denied"},
		"gets another name":           {`label='Other'`, "permission denied"},
		"is removed without a word":   {`revoked_at=clock_timestamp()`, "exact journal event"},
		"was used tomorrow":           {`last_used_at=clock_timestamp()+interval '1 day'`, "invalid note"},
		"was used a while ago":        {`last_used_at=clock_timestamp()-interval '1 day'`, "invalid note"},
		"is removed and used at once": {`revoked_at=clock_timestamp(),last_used_at=clock_timestamp()`, "stays removed"},
	} {
		tx, err := f.db.Begin(f.ctx, anna)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = tx.Tx.Exec(f.ctx, `UPDATE ssh_keys SET `+c.set+` WHERE key_id=$1`, existing.Key.ID); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("a key %s: %v", what, err)
		}
		tx.Tx.Rollback(f.ctx)
	}
	// Whoever owns the database is held to the same.
	admin, err := connect(f.ctx, f.adminPath)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	if _, err = admin.Exec(f.ctx, `UPDATE ssh_keys SET label='Other' WHERE key_id=$1`, existing.Key.ID); err == nil || !strings.Contains(err.Error(), "immutable") {
		t.Error("the owner of the database renames a key:", err)
	}
	// It was used just now, so it is not noted again.
	note := `UPDATE ssh_keys SET last_used_at=clock_timestamp() WHERE key_id=$1`
	if _, err = admin.Exec(f.ctx, note, existing.Key.ID); err != nil {
		t.Fatal(err)
	}
	if _, err = admin.Exec(f.ctx, note, existing.Key.ID); err == nil || !strings.Contains(err.Error(), "invalid note") {
		t.Error("its use is noted twice in an hour:", err)
	}
	if _, err = f.db.RemoveSSHKey(f.ctx, anna, "", existing.Key.ID); err != nil {
		t.Fatal(err)
	}
	tx, err := f.db.Begin(f.ctx, anna)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Tx.Rollback(f.ctx)
	event, err := tx.Append(f.ctx, "SSHKeyEnrolled", existing.Key.ID, map[string]string{"actor_id": annas, "fingerprint": existing.Key.Fingerprint, "public_sha256": "", "label": "Anna's"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Tx.Exec(f.ctx, `UPDATE ssh_keys SET revoked_at=NULL,changed_event_id=$2 WHERE key_id=$1`, existing.Key.ID, event); err == nil || !strings.Contains(err.Error(), "stays removed") {
		t.Error("a removed key comes back:", err)
	}
}

// Two callers can lose their replies independently. Even two simultaneous
// submissions from one account must leave only one receipt and one event.
func TestSSHKeyRequestReceiptsAreAtomicAndPrivate(t *testing.T) {
	f := newBrowserFixture(t)
	person, account := f.account(t, "Partner", "read")
	other, _ := f.account(t, "Other", "read")
	add := SSHKeyCommand{Label: "Laptop", Public: sshPublic(t)}
	type answer struct {
		out *SSHKeyResult
		err error
	}
	start, answers := make(chan struct{}), make(chan answer, 2)
	for range 2 {
		go func() {
			<-start
			out, err := f.db.AddSSHKey(f.ctx, person, "same", add)
			answers <- answer{out, err}
		}()
	}
	close(start)
	a, b := <-answers, <-answers
	if a.err != nil || b.err != nil || a.out.Replayed == b.out.Replayed || a.out.Key.EventID != b.out.Key.EventID {
		t.Fatal(a.out, a.err, b.out, b.err)
	}
	if _, err := f.db.RemoveSSHKey(f.ctx, person, "same", a.out.Key.ID); !errors.Is(err, ErrConflict) {
		t.Fatal("a removal replaced an enrollment", err)
	}
	check := func(scope Scope, want int) {
		t.Helper()
		tx, err := f.db.Begin(f.ctx, scope)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Tx.Rollback(f.ctx)
		var count int
		if err = tx.Tx.QueryRow(f.ctx, "SELECT count(*) FROM ssh_key_commands").Scan(&count); err != nil || count != want {
			t.Fatalf("visible receipts %d, want %d: %v", count, want, err)
		}
	}
	check(person, 1)
	check(other, 0)
	check(f.scope, 0)
	if _, err := f.db.AddSSHKey(f.ctx, other, "same", SSHKeyCommand{Label: "Desktop", Public: sshPublic(t)}); err != nil {
		t.Fatal("another account needs its own request IDs", err)
	}
	admin, err := connect(f.ctx, f.adminPath)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	// A receipt write failure must roll back both the journal entry and
	// the key change. This fixture has its own fresh database.
	if _, err = admin.Exec(f.ctx, "REVOKE INSERT ON ssh_key_commands FROM freightctl_runtime"); err != nil {
		t.Fatal(err)
	}
	if _, err = f.db.RemoveSSHKey(f.ctx, person, "end", a.out.Key.ID); !refusedBy(err, "42501", "ssh_key_commands") {
		t.Fatal("missing receipt did not stop the removal", err)
	}
	var count int
	if err = admin.QueryRow(f.ctx, "SELECT count(*) FROM events WHERE actor_id=$1 AND kind IN ('SSHKeyEnrolled','SSHKeyRevoked')", account).Scan(&count); err != nil || count != 1 {
		t.Fatal("wrong number of recorded changes", count, err)
	}
	if keys, err := f.db.SSHKeys(f.ctx, person, ""); err != nil || len(keys.Keys) != 1 || keys.Keys[0].EventID != a.out.Key.EventID {
		t.Fatal("the failed removal changed which key works", keys, err)
	}
	if _, err = admin.Exec(f.ctx, "GRANT INSERT ON ssh_key_commands TO freightctl_runtime"); err != nil {
		t.Fatal(err)
	}
	if out, err := f.db.RemoveSSHKey(f.ctx, person, "end", a.out.Key.ID); err != nil || out.Replayed || !out.Key.Removed {
		t.Fatal("the rollback prevented a later retry", out, err)
	}
	check(person, 2)
}

// A partner should keep the same login across an upgrade. Seed the last
// administrative-only schema and its event without using the new writer.
func TestSSHKeysSurviveTheUpgradeFrom214(t *testing.T) {
	ctx, adminRef, runtimeRef, password := migrationDatabase(t)
	admin, err := connect(ctx, adminRef)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	tx, err := admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if _, err = tx.Exec(ctx, "CREATE TABLE freightctl_schema(version integer PRIMARY KEY,digest text NOT NULL); GRANT SELECT ON freightctl_schema TO freightctl_runtime"); err != nil {
		t.Fatal(err)
	}
	for i, migration := range migrations[:214] {
		if _, err = tx.Exec(ctx, migration); err != nil {
			t.Fatal(i+1, err)
		}
		if _, err = tx.Exec(ctx, "INSERT INTO freightctl_schema VALUES($1,$2)", i+1, secure.Digest([]byte(migration))); err != nil {
			t.Fatal(err)
		}
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	token := filepath.Join(t.TempDir(), "credential")
	if err = secure.WriteToken(token); err != nil {
		t.Fatal(err)
	}
	scope := Scope{Tenant: secure.NewID(), Partner: secure.NewID()}
	if err = Provision(ctx, adminRef, scope.Tenant, scope.Partner, token); err != nil {
		t.Fatal(err)
	}
	credential, err := secure.ReadSecret(token, 64)
	if err != nil {
		t.Fatal(err)
	}
	scope.TokenHash = secure.Digest(credential.Bytes)
	credential.Close()
	var actor string
	if err = admin.QueryRow(ctx, "SELECT actor_id::text FROM credentials WHERE token_hash=$1", scope.TokenHash).Scan(&actor); err != nil {
		t.Fatal(err)
	}
	pub, id, event := sshPublic(t), secure.NewID(), secure.NewID()
	if _, err = admin.Exec(ctx, `INSERT INTO events(tenant_id,partner_id,event_id,actor_id,kind,resource_id,payload)
	 VALUES($1,$2,$3,$4::uuid,'SSHKeyEnrolled',$5,jsonb_build_object('actor_id',$4::uuid,'fingerprint',$6::text,'public_sha256',$7::text))`,
		scope.Tenant, scope.Partner, event, actor, id, pub.Fingerprint, secure.Digest(pub.Wire)); err != nil {
		t.Fatal(err)
	}
	if _, err = admin.Exec(ctx, `INSERT INTO ssh_keys(tenant_id,partner_id,key_id,actor_id,fingerprint,public_wire,changed_event_id)
	 VALUES($1,$2,$3,$4,$5,$6,$7)`, scope.Tenant, scope.Partner, id, actor, pub.Fingerprint, pub.Wire, event); err != nil {
		t.Fatal(err)
	}
	if err = Migrate(ctx, adminRef, password); err != nil {
		t.Fatal(err)
	}
	db, err := Open(ctx, runtimeRef)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Pool.Close()
	keys, err := db.SSHKeys(ctx, scope, "")
	if err != nil || len(keys.Keys) != 1 {
		t.Fatal(keys, err)
	}
	k := keys.Keys[0]
	if k.ID != id || k.EventID != event || k.Fingerprint != pub.Fingerprint || k.AddedBy != nil || k.AddedAt != nil || k.Label != "" {
		t.Fatal("upgrade changed the key or invented its history", k)
	}
	if _, err = db.AllowSSHKey(ctx, keys.Username, pub); err != nil {
		t.Fatal(err)
	}
	if _, err = db.RemoveSSHKey(ctx, scope, "retire", id); err != nil {
		t.Fatal(err)
	}
	if _, err = db.AllowSSHKey(ctx, keys.Username, pub); !errors.Is(err, ErrUnauthorized) {
		t.Fatal("old key still accepted", err)
	}
}

//go:build integration

package store

import (
	"errors"
	"path/filepath"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// TestAccountInactivityStopsUnusedAccountsUntilReactivated proves on real
// PostgreSQL that a partner's inactivity rule stops an account whose last
// use, and the rule's start, are older than the rule's days, at sign-in by
// token and by SSH key; never stops an account manager; lets a manager
// reactivate it with an event; renews stamps at most hourly at sign-in;
// gives every account a full window when the rule is turned on; and that
// the database refuses forged stamps, reactivations and rule changes.
func TestAccountInactivityStopsUnusedAccountsUntilReactivated(t *testing.T) {
	f := newBrowserFixture(t)
	ctx := f.ctx
	admin, err := connect(ctx, f.adminPath)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	// age runs one statement as the database owner with guards off, to
	// stand in for the passing of days.
	age := func(sql string, args ...any) {
		t.Helper()
		tx, err := admin.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(ctx)
		if _, err = tx.Exec(ctx, `SET LOCAL session_replication_role=replica`); err != nil {
			t.Fatal(err)
		}
		if _, err = tx.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
		if err = tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}
	signIn := func(s Scope) error {
		tx, err := f.db.Begin(ctx, s)
		if err == nil {
			_ = tx.Tx.Rollback(ctx)
		}
		return err
	}
	stamp := func(id string) time.Time {
		t.Helper()
		var at time.Time
		if err := admin.QueryRow(ctx, `SELECT last_used_at FROM account_activity WHERE actor_id=$1`, id).Scan(&at); err != nil {
			t.Fatal(id, err)
		}
		return at
	}
	scopeFor := func(hash string) Scope {
		return Scope{Tenant: f.scope.Tenant, Partner: f.scope.Partner, TokenHash: hash}
	}

	// The worker signs in with a token file and an SSH key; the deputy is a
	// second account manager; the reader is an ordinary account.
	tokenPath := filepath.Join(t.TempDir(), "worker.credential")
	if err = secure.WriteToken(tokenPath); err != nil {
		t.Fatal(err)
	}
	token, err := secure.ReadSecret(tokenPath, 64)
	if err != nil {
		t.Fatal(err)
	}
	workerHash := secure.Digest(token.Bytes)
	token.Close()
	ids := map[string]string{"worker": secure.NewID(), "deputy": secure.NewID(), "reader": secure.NewID()}
	hashes := map[string]string{"worker": workerHash, "deputy": secure.Digest([]byte("deputy " + secure.NewID())), "reader": secure.Digest([]byte("reader " + secure.NewID()))}
	grants := map[string][]string{"worker": {"read", "list", "write"}, "deputy": {"admin", "accounts_manage", "read", "list"}, "reader": {"read", "list"}}
	for _, name := range []string{"worker", "deputy", "reader"} {
		if _, err = f.db.ChangeAccount(ctx, f.scope, "inactivity-"+name, AccountCommand{Operation: "create", ID: ids[name], CredentialHash: hashes[name],
			Policy: &AccountPolicy{Label: name, Root: "/", Permissions: grants[name]}}); err != nil {
			t.Fatal(name, err)
		}
		// A new account is stamped when it is made.
		if at := stamp(ids[name]); time.Since(at) > time.Minute {
			t.Fatal(name, "was not stamped at creation", at)
		}
	}
	private, public := filepath.Join(t.TempDir(), "worker_ed25519"), filepath.Join(t.TempDir(), "worker_ed25519.pub")
	if err = secure.GenerateSSHHostIdentity(private, public); err != nil {
		t.Fatal(err)
	}
	pub, err := secure.ReadSSHPublic(public)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.db.AddSSHKey(ctx, f.scope, "", SSHKeyCommand{Account: ids["worker"], Label: "worker", Public: pub}); err != nil {
		t.Fatal(err)
	}
	sshName := f.scope.Tenant + "." + f.scope.Partner + "." + ids["worker"]
	if _, err = f.db.AllowSSHKey(ctx, sshName, pub); err != nil {
		t.Fatal("ssh before any rule", err)
	}

	// The rule starts off; malformed, stale and unauthorized changes are refused.
	rule, _, err := f.db.AccountInactivity(ctx, f.scope, 0)
	if err != nil || rule.InactiveDays != nil || rule.Revision != 0 {
		t.Fatal("initial rule", rule, err)
	}
	days := func(n int) *int { return &n }
	for _, bad := range []AccountInactivityCommand{{InactiveDays: days(6)}, {InactiveDays: days(3651)}, {InactiveDays: days(30), ExpectedRevision: -1}} {
		if _, err = f.db.SetAccountInactivity(ctx, f.scope, bad); !errors.Is(err, ErrInactivityInput) {
			t.Fatal("malformed rule", bad, err)
		}
	}
	if _, err = f.db.SetAccountInactivity(ctx, f.scope, AccountInactivityCommand{InactiveDays: days(30), ExpectedRevision: 1}); !errors.Is(err, ErrRevision) {
		t.Fatal("stale revision", err)
	}
	if _, err = f.db.SetAccountInactivity(ctx, scopeFor(hashes["reader"]), AccountInactivityCommand{InactiveDays: days(30)}); !errors.Is(err, ErrForbidden) {
		t.Fatal("a reader set the rule", err)
	}
	if _, _, err = f.db.AccountInactivity(ctx, f.scope, 6); !errors.Is(err, ErrInactivityInput) {
		t.Fatal("malformed preview", err)
	}
	set, err := f.db.SetAccountInactivity(ctx, f.scope, AccountInactivityCommand{InactiveDays: days(30)})
	if err != nil || set.Replayed || set.Rule.Revision != 1 || *set.Rule.InactiveDays != 30 || set.Rule.EnabledAt == nil || set.Rule.Stopped != 0 {
		t.Fatal("turn on", set, err)
	}
	again, err := f.db.SetAccountInactivity(ctx, f.scope, AccountInactivityCommand{InactiveDays: days(30)})
	if err != nil || !again.Replayed || again.Rule.Revision != 1 {
		t.Fatal("replay", again, err)
	}

	// Forty days pass with nobody signing in.
	age(`UPDATE account_activity SET last_used_at=last_used_at-interval '40 days' WHERE actor_id=ANY($1::uuid[])`, []string{ids["worker"], ids["deputy"], ids["reader"]})
	age(`UPDATE account_inactivity_policies SET enabled_at=enabled_at-interval '40 days'`)
	if err = signIn(scopeFor(workerHash)); !errors.Is(err, ErrUnauthorized) {
		t.Fatal("a stopped account signed in by token", err)
	}
	if _, err = f.db.AllowSSHKey(ctx, sshName, pub); !errors.Is(err, ErrUnauthorized) {
		t.Fatal("a stopped account signed in by SSH key", err)
	}
	if err = signIn(scopeFor(hashes["deputy"])); err != nil {
		t.Fatal("an account manager was stopped", err)
	}
	worker, err := f.db.Account(ctx, f.scope, ids["worker"])
	if err != nil || worker.State != "inactive" || worker.LastUsedAt == nil || time.Since(*worker.LastUsedAt) < 39*24*time.Hour {
		t.Fatal("stopped account state", worker, err)
	}
	// It stopped ten days ago: the later of its stamp and the rule's start,
	// both forty days old, plus thirty.
	current, _, err := f.db.AccountInactivity(ctx, f.scope, 0)
	if err != nil {
		t.Fatal(err)
	}
	baseline := *worker.LastUsedAt
	if current.EnabledAt.After(baseline) {
		baseline = *current.EnabledAt
	}
	if worker.StopsAt == nil || !worker.StopsAt.Equal(baseline.Add(30*24*time.Hour)) {
		t.Fatal("stopped account's stop time", worker.StopsAt, worker.LastUsedAt, current.EnabledAt)
	}
	if deputy, err := f.db.Account(ctx, f.scope, ids["deputy"]); err != nil || deputy.StopsAt != nil || deputy.State != "active" {
		t.Fatal("a manager has a stop time", deputy, err)
	}
	// Attention lists both stopped accounts, at their stop times, and
	// never the manager the rule cannot stop, even one unused as long (its
	// sign-in above renewed its stamp, so it is aged again here).
	age(`UPDATE account_activity SET last_used_at=clock_timestamp()-interval '40 days' WHERE actor_id=$1`, ids["deputy"])
	stopping := func(s Scope, horizon time.Duration) AttentionSection {
		t.Helper()
		a, err := f.db.Attention(ctx, s, horizon)
		if err != nil || len(a.Sections) != 12 || a.Sections[9].Kind != "accounts_stopping" {
			t.Fatal("attention", a, err)
		}
		return a.Sections[9]
	}
	if sec := stopping(f.scope, 24*time.Hour); !sec.Visible || len(sec.Items) != 2 || sec.Items[0].Detail != "stopped" || sec.Items[1].Detail != "stopped" ||
		(sec.Items[0].ResourceID != ids["worker"] && sec.Items[1].ResourceID != ids["worker"]) || (sec.Items[0].ResourceID != ids["reader"] && sec.Items[1].ResourceID != ids["reader"]) {
		t.Fatal("stopped accounts in attention", sec)
	}
	rule, preview, err := f.db.AccountInactivity(ctx, f.scope, 60)
	if err != nil || rule.Stopped != 2 || rule.StoppingSoon != 0 || preview == nil || preview.WouldStop != 0 {
		t.Fatal("stopped count and a longer preview", rule, preview, err)
	}
	if _, preview, err = f.db.AccountInactivity(ctx, f.scope, 7); err != nil || preview.WouldStop != 2 {
		t.Fatal("a shorter preview", preview, err)
	}

	// The database refuses forged stamps and reactivations.
	forge := func(actor, sql string, args ...any) error {
		t.Helper()
		tx, err := f.db.scopedTransaction(ctx, Scope{Tenant: f.scope.Tenant, Partner: f.scope.Partner}, pgx.TxOptions{})
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(ctx)
		if _, err = tx.Exec(ctx, `SELECT set_config('freightctl.actor_id',$1,true)`, actor); err != nil {
			t.Fatal(err)
		}
		_, err = tx.Exec(ctx, sql, args...)
		return err
	}
	for name, attempt := range map[string]func() error{
		"a stopped account restarting itself": func() error {
			return forge(ids["worker"], `UPDATE account_activity SET last_used_at=now() WHERE actor_id=$1`, ids["worker"])
		},
		"a manager stamping another account's use": func() error {
			return forge(ids["deputy"], `UPDATE account_activity SET last_used_at=now() WHERE actor_id=$1`, ids["worker"])
		},
		"a backdated stamp": func() error {
			return forge(ids["deputy"], `UPDATE account_activity SET last_used_at=now()-interval '1 day' WHERE actor_id=$1`, ids["deputy"])
		},
		"a reactivation without its event": func() error {
			return forge(ids["deputy"], `UPDATE account_activity SET last_used_at=now(),reactivated_by=$1,reactivated_event_id=$2 WHERE actor_id=$3`, ids["deputy"], secure.NewID(), ids["worker"])
		},
		"a rule change without its event": func() error {
			return forge(ids["deputy"], `UPDATE account_inactivity_policies SET inactive_days=3650,revision=revision+1`)
		},
		"a deleted rule": func() error {
			return forge(ids["deputy"], `DELETE FROM account_inactivity_policies`)
		},
	} {
		// Refused by a guard, a grant or a reference, not by a mistake in
		// the statement itself.
		var refusal *pgconn.PgError
		if err := attempt(); !errors.As(err, &refusal) || (refusal.Code != "42501" && refusal.Code != "23514" && refusal.Code != "23503") {
			t.Fatal("database did not refuse", name, err)
		}
	}
	// The same harness accepts an account in use stamping its own use.
	if err = forge(ids["deputy"], `UPDATE account_activity SET last_used_at=now() WHERE actor_id=$1`, ids["deputy"]); err != nil {
		t.Fatal("valid control: an account stamping its own use", err)
	}

	// Only a manager reactivates; the event is recorded and sign-in works.
	if _, err = f.db.ReactivateAccount(ctx, scopeFor(hashes["deputy"]), secure.NewID()); !errors.Is(err, ErrNotFound) {
		t.Fatal("reactivating an unknown account", err)
	}
	back, err := f.db.ReactivateAccount(ctx, scopeFor(hashes["deputy"]), ids["worker"])
	if err != nil || !back.Reactivated || back.Account.State != "active" || back.Account.Revision != worker.Revision {
		t.Fatal("reactivate", back, err)
	}
	if back.Account.StopsAt == nil || time.Until(*back.Account.StopsAt) < 29*24*time.Hour {
		t.Fatal("a reactivated account's new stop time", back.Account.StopsAt)
	}
	// The reader was last used 25 days ago: it stops within the week.
	age(`UPDATE account_activity SET last_used_at=clock_timestamp()-interval '25 days' WHERE actor_id=$1`, ids["reader"])
	if rule, _, err = f.db.AccountInactivity(ctx, f.scope, 0); err != nil || rule.Stopped != 0 || rule.StoppingSoon != 1 {
		t.Fatal("stopping within the week", rule, err)
	}
	reader, err := f.db.Account(ctx, f.scope, ids["reader"])
	if err != nil || reader.State != "active" || reader.StopsAt == nil || time.Until(*reader.StopsAt) > 5*24*time.Hour || time.Until(*reader.StopsAt) < 4*24*time.Hour {
		t.Fatal("the reader's stop time", reader, err)
	}
	// Within a week's horizon it is listed as stopping, at its stop time;
	// within a day's it is not; a non-manager cannot see the section.
	if sec := stopping(f.scope, 7*24*time.Hour); !sec.Visible || len(sec.Items) != 1 || sec.Items[0].ResourceID != ids["reader"] || sec.Items[0].Detail != "stops_unless_used" ||
		sec.Items[0].Label != "reader" || !sec.Items[0].At.Equal(reader.StopsAt.UTC()) {
		t.Fatal("stopping accounts in attention", sec, reader.StopsAt)
	}
	if sec := stopping(f.scope, 24*time.Hour); len(sec.Items) != 0 {
		t.Fatal("a day's horizon listed a stop five days out", sec)
	}
	if sec := stopping(scopeFor(workerHash), 24*time.Hour); sec.Visible || len(sec.Items) != 0 {
		t.Fatal("a non-manager saw accounts stopping", sec)
	}
	var kind, by string
	if err = admin.QueryRow(ctx, `SELECT e.kind,a.reactivated_by::text FROM account_activity a JOIN events e ON (e.tenant_id,e.partner_id,e.event_id)=(a.tenant_id,a.partner_id,a.reactivated_event_id) WHERE a.actor_id=$1`, ids["worker"]).Scan(&kind, &by); err != nil || kind != "AccountReactivated" || by != ids["deputy"] {
		t.Fatal("reactivation event", kind, by, err)
	}
	if err = signIn(scopeFor(workerHash)); err != nil {
		t.Fatal("a reactivated account could not sign in", err)
	}
	if _, err = f.db.AllowSSHKey(ctx, sshName, pub); err != nil {
		t.Fatal("a reactivated account could not sign in by SSH key", err)
	}
	if repeat, err := f.db.ReactivateAccount(ctx, f.scope, ids["worker"]); err != nil || repeat.Reactivated {
		t.Fatal("a second reactivation changed something", repeat, err)
	}

	// Sign-in renews a stamp over an hour old and leaves a recent one.
	age(`UPDATE account_activity SET last_used_at=clock_timestamp()-interval '2 hours' WHERE actor_id=$1`, ids["worker"])
	if err = signIn(scopeFor(workerHash)); err != nil {
		t.Fatal(err)
	}
	if at := stamp(ids["worker"]); time.Since(at) > time.Minute {
		t.Fatal("an old stamp was not renewed", at)
	}
	age(`UPDATE account_activity SET last_used_at=clock_timestamp()-interval '10 minutes' WHERE actor_id=$1`, ids["worker"])
	recent := stamp(ids["worker"])
	if err = signIn(scopeFor(workerHash)); err != nil {
		t.Fatal(err)
	}
	if !stamp(ids["worker"]).Equal(recent) {
		t.Fatal("a stamp under an hour old was rewritten")
	}

	// Turned off, nobody is stopped; turned on again, every account gets
	// the full window from that moment, however old its stamp.
	age(`UPDATE account_activity SET last_used_at=clock_timestamp()-interval '400 days' WHERE actor_id=$1`, ids["reader"])
	off, err := f.db.SetAccountInactivity(ctx, f.scope, AccountInactivityCommand{ExpectedRevision: 1})
	if err != nil || off.Rule.InactiveDays != nil || off.Rule.EnabledAt != nil || off.Rule.Revision != 2 {
		t.Fatal("turn off", off, err)
	}
	if err = signIn(scopeFor(hashes["reader"])); err != nil {
		t.Fatal("rule off but stopped", err)
	}
	age(`UPDATE account_activity SET last_used_at=clock_timestamp()-interval '400 days' WHERE actor_id=$1`, ids["reader"])
	on, err := f.db.SetAccountInactivity(ctx, f.scope, AccountInactivityCommand{InactiveDays: days(30), ExpectedRevision: 2})
	if err != nil || on.Rule.Revision != 3 || on.Rule.Stopped != 0 || on.Rule.EnabledAt == nil || time.Since(*on.Rule.EnabledAt) > time.Minute {
		t.Fatal("turn on again", on, err)
	}
	if err = signIn(scopeFor(hashes["reader"])); err != nil {
		t.Fatal("a rule just turned on stopped an account at once", err)
	}
	// Changing the days of a rule that stays on keeps its start.
	age(`UPDATE account_inactivity_policies SET enabled_at=enabled_at-interval '100 days'`)
	age(`UPDATE account_activity SET last_used_at=clock_timestamp()-interval '400 days' WHERE actor_id=$1`, ids["reader"])
	longer, err := f.db.SetAccountInactivity(ctx, f.scope, AccountInactivityCommand{InactiveDays: days(90), ExpectedRevision: 3})
	if err != nil || longer.Rule.EnabledAt == nil || time.Since(*longer.Rule.EnabledAt) < 99*24*time.Hour || longer.Rule.Stopped != 1 {
		t.Fatal("changing the days moved the start", longer, err)
	}
	if err = signIn(scopeFor(hashes["reader"])); !errors.Is(err, ErrUnauthorized) {
		t.Fatal("a stopped reader signed in", err)
	}
	// An account made long after the rule's start still gets its full window.
	late := Scope{Tenant: f.scope.Tenant, Partner: f.scope.Partner, TokenHash: secure.Digest([]byte("late " + secure.NewID()))}
	if _, err = f.db.ChangeAccount(ctx, f.scope, "inactivity-late", AccountCommand{Operation: "create", ID: secure.NewID(), CredentialHash: late.TokenHash,
		Policy: &AccountPolicy{Label: "late", Root: "/", Permissions: []string{"read"}}}); err != nil {
		t.Fatal(err)
	}
	if err = signIn(late); err != nil {
		t.Fatal("a new account was stopped by an old rule", err)
	}

	// A revoked account is not reactivated.
	if _, err = f.db.ChangeAccount(ctx, f.scope, "inactivity-revoke", AccountCommand{Operation: "revoke", ID: ids["reader"], ExpectedRevision: 1}); err != nil {
		t.Fatal(err)
	}
	if _, err = f.db.ReactivateAccount(ctx, f.scope, ids["reader"]); !errors.Is(err, ErrState) {
		t.Fatal("reactivated a revoked account", err)
	}
}

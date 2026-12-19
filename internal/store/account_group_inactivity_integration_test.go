//go:build integration

package store

import (
	"errors"
	"strings"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// TestGroupInactivityRuleStopsItsMembersSooner proves migration 174 on real
// PostgreSQL. With the partner's rule at 90 days and a contractors group's
// at 30, and accounts last used 40 days ago: the contractor is refused at
// sign-in, shown as inactive with the group's stop date and listed in
// Attention, while a staff account outside the group and an account
// manager inside it are not; a member about to reach the group's date gets
// a stop notice for that date. Taking the contractor out of the group,
// turning the group's rule off and retiring the group each lift it at
// once. Only account managers set group rules, a retired group cannot be
// given one, stale revisions are refused, a repeat is a replay, and the
// database refuses a rule row without its exact event.
func TestGroupInactivityRuleStopsItsMembersSooner(t *testing.T) {
	f := newBrowserFixture(t)
	ctx := f.ctx
	admin, err := connect(ctx, f.adminPath)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	// age runs statements as the database owner with guards off, to stand
	// in for the passing of days.
	age := func(statements ...string) {
		t.Helper()
		tx, err := admin.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(ctx)
		for _, sql := range append([]string{`SET LOCAL session_replication_role=replica`}, statements...) {
			if _, err = tx.Exec(ctx, sql); err != nil {
				t.Fatal(err)
			}
		}
		if err = tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}
	account := func(key string, permissions ...string) (string, Scope) {
		t.Helper()
		token := []byte(strings.Repeat(key, 64))
		id := secure.NewID()
		if _, err := f.db.ChangeAccount(ctx, f.scope, "group-stop-"+key, AccountCommand{Operation: "create", ID: id, CredentialHash: secure.Digest(token),
			Policy: &AccountPolicy{Label: "Account " + key, Root: "/", Permissions: permissions}}); err != nil {
			t.Fatal(err)
		}
		return id, Scope{Tenant: f.scope.Tenant, Partner: f.scope.Partner, TokenHash: secure.Digest(token)}
	}
	signIn := func(s Scope) error {
		tx, err := f.db.Begin(ctx, s)
		if err == nil {
			_ = tx.Tx.Rollback(ctx)
		}
		return err
	}
	state := func(id string) (string, *time.Time) {
		t.Helper()
		a, err := f.db.Account(ctx, f.scope, id)
		if err != nil {
			t.Fatal(err)
		}
		return a.State, a.StopsAt
	}
	contractor, contractorScope := account("c", "read", "list")
	soon, _ := account("n", "read", "list")
	staff, staffScope := account("s", "read", "list")
	deputy, deputyScope := account("d", "read", "list", "admin", "accounts_manage")
	group := secure.NewID()
	members := func(revision int64, ids ...string) {
		t.Helper()
		op := "update"
		if revision == 0 {
			op = "create"
		}
		if _, err := f.db.ChangeAccountGroup(ctx, f.scope, AccountGroupCommand{Operation: op, ID: group, ExpectedRevision: revision,
			Group: &AccountGroupInput{Label: "Contractors", Members: ids}}); err != nil {
			t.Fatal(op, err)
		}
	}
	members(0, contractor, soon, deputy)
	days := func(n int) *int { return &n }

	// Malformed, unknown, stale and unauthorized changes are refused.
	for name, attempt := range map[string]struct {
		scope Scope
		group string
		c     AccountInactivityCommand
		want  error
	}{
		"six days":            {f.scope, group, AccountInactivityCommand{InactiveDays: days(6)}, ErrInactivityInput},
		"an unknown group":    {f.scope, secure.NewID(), AccountInactivityCommand{InactiveDays: days(30)}, ErrNotFound},
		"a stale revision":    {f.scope, group, AccountInactivityCommand{InactiveDays: days(30), ExpectedRevision: 1}, ErrRevision},
		"a non-manager":       {staffScope, group, AccountInactivityCommand{InactiveDays: days(30)}, ErrForbidden},
		"a malformed group":   {f.scope, "not-a-group", AccountInactivityCommand{InactiveDays: days(30)}, ErrInactivityInput},
		"a negative revision": {f.scope, group, AccountInactivityCommand{InactiveDays: days(30), ExpectedRevision: -1}, ErrInactivityInput},
	} {
		if _, err := f.db.SetAccountGroupInactivity(ctx, attempt.scope, attempt.group, attempt.c); !errors.Is(err, attempt.want) {
			t.Fatal(name, err)
		}
	}
	if _, err = f.db.SetAccountInactivity(ctx, f.scope, AccountInactivityCommand{InactiveDays: days(90)}); err != nil {
		t.Fatal(err)
	}
	set, err := f.db.SetAccountGroupInactivity(ctx, f.scope, group, AccountInactivityCommand{InactiveDays: days(30)})
	if err != nil || set.Replayed || set.Rule.Revision != 1 || *set.Rule.InactiveDays != 30 || set.Rule.EnabledAt == nil || set.Rule.Stopped != 0 {
		t.Fatalf("turn on: %+v %v", set, err)
	}
	if again, err := f.db.SetAccountGroupInactivity(ctx, f.scope, group, AccountInactivityCommand{InactiveDays: days(30)}); err != nil || !again.Replayed || again.Rule.Revision != 1 {
		t.Fatal("replay", again, err)
	}

	// Both rules began 100 days ago. The contractor, the staff account and
	// the deputy were last used 40 days ago; the member about to stop, 25.
	ids := "'" + strings.Join([]string{contractor, staff, deputy}, "','") + "'"
	age(`UPDATE account_inactivity_policies SET enabled_at=enabled_at-interval '100 days' WHERE tenant_id='`+f.scope.Tenant+`'`,
		`UPDATE account_group_inactivity_policies SET enabled_at=enabled_at-interval '100 days' WHERE tenant_id='`+f.scope.Tenant+`'`,
		`UPDATE account_activity SET last_used_at=clock_timestamp()-interval '40 days' WHERE actor_id IN (`+ids+`)`,
		`UPDATE account_activity SET last_used_at=clock_timestamp()-interval '25 days' WHERE actor_id='`+soon+`'`)
	if err = signIn(contractorScope); !errors.Is(err, ErrUnauthorized) {
		t.Fatal("the group's rule did not stop its member", err)
	}
	if err = signIn(staffScope); err != nil {
		t.Fatal("the group's rule stopped an account outside it", err)
	}
	if err = signIn(deputyScope); err != nil {
		t.Fatal("the group's rule stopped an account manager", err)
	}
	st, stops := state(contractor)
	if st != "inactive" || stops == nil || time.Until(*stops) > -9*24*time.Hour || time.Until(*stops) < -11*24*time.Hour {
		t.Fatal("the contractor's state", st, stops)
	}
	if st, stops = state(staff); st != "active" || stops == nil || time.Until(*stops) < 49*24*time.Hour {
		t.Fatal("the staff account follows the partner's 90 days", st, stops)
	}
	rule, preview, err := f.db.AccountGroupInactivity(ctx, f.scope, group, 35)
	if err != nil || rule.Stopped != 1 || rule.StoppingSoon != 1 || preview.WouldStop != 1 {
		t.Fatalf("the group's counts: %+v %+v %v", rule, preview, err)
	}
	a, err := f.db.Attention(ctx, f.scope, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range a.Sections {
		if s.Kind == "accounts_stopping" && (len(s.Items) != 1 || s.Items[0].ResourceID != contractor || s.Items[0].Detail != "stopped") {
			t.Fatalf("Attention: %+v", s)
		}
	}

	// A member about to reach the group's date is warned for that date.
	if _, err = f.db.SetAccountNoticeAddress(ctx, f.scope, AccountNoticeCommand{AccountID: soon, Address: "soon@partner.example"}); err != nil {
		t.Fatal(err)
	}
	lead := 7
	if _, err = f.db.SetAccountNoticeSettings(ctx, f.scope, AccountNoticeSettingsCommand{LeadDays: &lead, Mail: &NotificationMail{Address: "127.0.0.1:2525",
		ServerName: "relay.freightctl.test", CAReference: "/etc/freightctl/relay-ca.pem", CASHA256: strings.Repeat("c", 64), From: "freightctl@corp.example"}}); err != nil {
		t.Fatal(err)
	}
	if n, err := f.db.TickAccountStopNotices(ctx, f.scope); err != nil || n != 1 {
		t.Fatal("notice tick", n, err)
	}
	var queued, want time.Time
	if err = admin.QueryRow(ctx, `SELECT n.stops_at,y.last_used_at+interval '30 days' FROM account_stop_notices n JOIN account_activity y USING(tenant_id,partner_id,actor_id)
		WHERE n.actor_id=$1`, soon).Scan(&queued, &want); err != nil || !queued.Equal(want) {
		t.Fatal("the notice is not for the group's date", queued, want, err)
	}

	// Each way out lifts the group's rule at once: leaving the group,
	members(1, soon, deputy)
	if st, _ = state(contractor); st != "active" {
		t.Fatal("leaving the group did not lift its rule", st)
	}
	members(2, contractor, soon, deputy)
	if st, _ = state(contractor); st != "inactive" {
		t.Fatal("rejoining the group did not apply its rule", st)
	}
	// turning the rule off,
	off, err := f.db.SetAccountGroupInactivity(ctx, f.scope, group, AccountInactivityCommand{ExpectedRevision: 1})
	if err != nil || off.Rule.Revision != 2 || off.Rule.InactiveDays != nil || off.Rule.EnabledAt != nil {
		t.Fatal("turn off", off, err)
	}
	if st, _ = state(contractor); st != "active" {
		t.Fatal("turning the rule off did not lift it", st)
	}
	// and turning it on again counts from now, so nobody stops at once.
	on, err := f.db.SetAccountGroupInactivity(ctx, f.scope, group, AccountInactivityCommand{InactiveDays: days(30), ExpectedRevision: 2})
	if err != nil || on.Rule.Revision != 3 || on.Rule.Stopped != 0 {
		t.Fatal("turn on again", on, err)
	}
	if st, _ = state(contractor); st != "active" {
		t.Fatal("a rule turned on stopped a member at once", st)
	}
	age(`UPDATE account_group_inactivity_policies SET enabled_at=enabled_at-interval '100 days' WHERE tenant_id='` + f.scope.Tenant + `'`)
	if st, _ = state(contractor); st != "inactive" {
		t.Fatal("the rule did not apply again", st)
	}
	// Retiring the group lifts it too, and a retired group gets no rule.
	if _, err = f.db.ChangeAccountGroup(ctx, f.scope, AccountGroupCommand{Operation: "retire", ID: group, ExpectedRevision: 3}); err != nil {
		t.Fatal(err)
	}
	if st, _ = state(contractor); st != "active" {
		t.Fatal("retiring the group did not lift its rule", st)
	}
	if _, err = f.db.SetAccountGroupInactivity(ctx, f.scope, group, AccountInactivityCommand{InactiveDays: days(60), ExpectedRevision: 3}); !errors.Is(err, ErrState) {
		t.Fatal("a retired group was given a rule", err)
	}
	if off, err = f.db.SetAccountGroupInactivity(ctx, f.scope, group, AccountInactivityCommand{ExpectedRevision: 3}); err != nil || off.Rule.Revision != 4 {
		t.Fatal("turning a retired group's rule off", off, err)
	}

	// The database refuses a rule row without its exact event, even from a
	// manager's transaction.
	tx, err := f.db.scopedTransaction(ctx, Scope{Tenant: f.scope.Tenant, Partner: f.scope.Partner}, pgx.TxOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if _, err = tx.Exec(ctx, `SELECT set_config('freightctl.actor_id',$1,true)`, deputy); err != nil {
		t.Fatal(err)
	}
	_, err = tx.Exec(ctx, `UPDATE account_group_inactivity_policies SET inactive_days=7,enabled_at=clock_timestamp(),revision=revision+1 WHERE group_id=$1`, group)
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "42501" {
		t.Fatal("a rule row without its event", err)
	}
}

//go:build integration

package store

import (
	"errors"
	"strings"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
)

// TestAccountStopNoticesQueueOncePerStopAndSupersedeWhenUsed proves
// migration 168 on real PostgreSQL. With a 30-day rule that began 25 days
// ago and notices 7 days ahead: an account with a notice address gets one
// notice for its stop date (never two), an account without an address, a
// recently used account and an account manager get none; the claimed
// notice goes to the account's own address through the relay and is
// recorded as sent under its fence; a notice for an account used since it
// was queued is superseded, not sent; and the database refuses a notice
// outside the window and any change by a non-manager.
func TestAccountStopNoticesQueueOncePerStopAndSupersedeWhenUsed(t *testing.T) {
	f := newBrowserFixture(t)
	ctx := f.ctx
	admin, err := connect(ctx, f.adminPath)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	account := func(key string, permissions ...string) (string, Scope) {
		t.Helper()
		token := []byte(strings.Repeat(key, 64))
		id := secure.NewID()
		if _, err := f.db.ChangeAccount(ctx, f.scope, "stop-"+key, AccountCommand{Operation: "create", ID: id, CredentialHash: secure.Digest(token),
			Policy: &AccountPolicy{Label: "Account " + key, Root: "/", Permissions: permissions}}); err != nil {
			t.Fatal(err)
		}
		return id, Scope{Tenant: f.scope.Tenant, Partner: f.scope.Partner, TokenHash: secure.Digest(token)}
	}
	address := func(id, to string) {
		t.Helper()
		if _, err := f.db.SetAccountNoticeAddress(ctx, f.scope, AccountNoticeCommand{AccountID: id, Address: to}); err != nil {
			t.Fatal(err)
		}
	}
	alice, _ := account("a", "read", "list")
	bob, _ := account("b", "read", "list")
	carol, carolScope := account("c", "read", "list")
	dave, _ := account("d", "read", "list", "admin", "accounts_manage")
	address(alice, "alice@partner.example")
	address(carol, "carol@partner.example")
	address(dave, "dave@partner.example")
	days := 30
	if _, err = f.db.SetAccountInactivity(ctx, f.scope, AccountInactivityCommand{InactiveDays: &days}); err != nil {
		t.Fatal(err)
	}
	// As the database owner: the rule and every account's last use began
	// 25 days ago, except that Carol signed in just now.
	used := func(statements ...string) {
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
	stamp := func(actor, when string) string {
		return `INSERT INTO account_activity(tenant_id,partner_id,actor_id,last_used_at) VALUES('` + f.scope.Tenant + `','` + f.scope.Partner + `','` + actor + `',` + when + `)
			ON CONFLICT (tenant_id,partner_id,actor_id) DO UPDATE SET last_used_at=EXCLUDED.last_used_at`
	}
	used(`UPDATE account_inactivity_policies SET enabled_at=enabled_at-interval '25 days' WHERE tenant_id='`+f.scope.Tenant+`'`,
		stamp(alice, `clock_timestamp()-interval '25 days'`), stamp(bob, `clock_timestamp()-interval '25 days'`),
		stamp(dave, `clock_timestamp()-interval '25 days'`), stamp(carol, `clock_timestamp()`))

	// Off: nothing is queued.
	if n, err := f.db.TickAccountStopNotices(ctx, f.scope); err != nil || n != 0 {
		t.Fatal("notices off queued something", n, err)
	}
	lead := 7
	relay := &NotificationMail{Address: "127.0.0.1:2525", ServerName: "relay.freightctl.test", CAReference: "/etc/freightctl/relay-ca.pem", CASHA256: strings.Repeat("c", 64),
		From: "freightctl@corp.example"}
	if _, err = f.db.SetAccountNoticeSettings(ctx, f.scope, AccountNoticeSettingsCommand{LeadDays: &lead, Mail: &NotificationMail{Address: relay.Address, ServerName: relay.ServerName,
		CAReference: relay.CAReference, CASHA256: relay.CASHA256, From: relay.From, To: "someone@partner.example"}}); !errors.Is(err, ErrNoticeInput) {
		t.Fatal("a relay with a fixed recipient was accepted", err)
	}
	on, err := f.db.SetAccountNoticeSettings(ctx, f.scope, AccountNoticeSettingsCommand{LeadDays: &lead, Mail: relay})
	if err != nil || on.Settings.Revision != 1 {
		t.Fatalf("turn on: %+v %v", on, err)
	}
	if again, err := f.db.SetAccountNoticeSettings(ctx, f.scope, AccountNoticeSettingsCommand{LeadDays: &lead, Mail: relay}); err != nil || !again.Replayed {
		t.Fatal("repeat", again, err)
	}
	// Carol (who just signed in anyway: any signed-in request counts as
	// use) may not queue notices.
	if _, err = f.db.TickAccountStopNotices(ctx, carolScope); !errors.Is(err, ErrForbidden) {
		t.Fatal("an ordinary account queued notices", err)
	}

	// Only Alice: Bob has no address, Carol stops in 30 days, Dave is a
	// manager. A second tick queues nothing more.
	if n, err := f.db.TickAccountStopNotices(ctx, f.scope); err != nil || n != 1 {
		t.Fatal("first tick", n, err)
	}
	if n, err := f.db.TickAccountStopNotices(ctx, f.scope); err != nil || n != 0 {
		t.Fatal("second tick", n, err)
	}
	j, err := f.db.ClaimAccountStopNotice(ctx, f.scope, time.Minute)
	if err != nil || j.AccountID != alice || j.Superseded || j.Mail == nil || j.Mail.To != "alice@partner.example" || j.Mail.From != relay.From || j.Label != "Account a" ||
		j.StopsAt.Before(time.Now().Add(4*24*time.Hour)) || j.StopsAt.After(time.Now().Add(6*24*time.Hour)) {
		t.Fatalf("claim: %+v %v", j, err)
	}
	if _, err = f.db.ClaimAccountStopNotice(ctx, f.scope, time.Minute); !errors.Is(err, ErrNotFound) {
		t.Fatal("a leased notice was claimed twice", err)
	}
	status := 250
	if err = f.db.FinishAccountStopNotice(ctx, f.scope, j, AccountStopNoticeOutcome{State: "sent", Status: &status}); err != nil {
		t.Fatal(err)
	}
	if err = f.db.FinishAccountStopNotice(ctx, f.scope, j, AccountStopNoticeOutcome{State: "sent", Status: &status}); !errors.Is(err, ErrConflict) {
		t.Fatal("a finished notice was finished again", err)
	}

	// Bob gets an address and a notice, then signs in before it is sent:
	// the notice is superseded, not mailed.
	address(bob, "bob@partner.example")
	if n, err := f.db.TickAccountStopNotices(ctx, f.scope); err != nil || n != 1 {
		t.Fatal("tick for Bob", n, err)
	}
	used(stamp(bob, `clock_timestamp()`))
	j, err = f.db.ClaimAccountStopNotice(ctx, f.scope, time.Minute)
	if err != nil || j.AccountID != bob || !j.Superseded || j.Mail != nil {
		t.Fatalf("claim after use: %+v %v", j, err)
	}
	words := "550 5.1.1 <bob@partner.example> unknown"
	if err = f.db.FinishAccountStopNotice(ctx, f.scope, j, AccountStopNoticeOutcome{State: "failed", Error: &words}); !errors.Is(err, ErrNoticeInput) {
		t.Fatal("a relay's own words were recorded", err)
	}
	if err = f.db.FinishAccountStopNotice(ctx, f.scope, j, AccountStopNoticeOutcome{State: "superseded"}); err != nil {
		t.Fatal(err)
	}
	var sent, superseded, events int
	if err = admin.QueryRow(ctx, `SELECT count(*) FILTER (WHERE state='sent'),count(*) FILTER (WHERE state='superseded') FROM account_stop_notices WHERE tenant_id=$1`, f.scope.Tenant).
		Scan(&sent, &superseded); err != nil || sent != 1 || superseded != 1 {
		t.Fatal("notice states", sent, superseded, err)
	}
	if err = admin.QueryRow(ctx, `SELECT count(*) FROM events WHERE tenant_id=$1 AND kind LIKE 'AccountStopNotice%' AND payload::text LIKE '%partner.example%'`, f.scope.Tenant).
		Scan(&events); err != nil || events != 0 {
		t.Fatal("an event carries an address", events, err)
	}

	// Account managers read each notice's outcome, newest first, a page at
	// a time; nobody else does, and a page names only this partner's
	// notices.
	first, err := f.db.AccountStopNotices(ctx, f.scope, "", 1)
	if err != nil || len(first.Notices) != 1 || first.Next == "" || first.Notices[0].AccountID != bob || first.Notices[0].Label != "Account b" ||
		first.Notices[0].State != "superseded" || first.Notices[0].Attempts != 0 || first.Notices[0].NextAttemptAt != nil || first.Notices[0].LastError != nil {
		t.Fatalf("first page: %+v %v", first, err)
	}
	rest, err := f.db.AccountStopNotices(ctx, f.scope, first.Next, 100)
	if err != nil || len(rest.Notices) != 1 || rest.Next != "" {
		t.Fatalf("second page: %+v %v", rest, err)
	}
	if n := rest.Notices[0]; n.AccountID != alice || n.State != "sent" || n.Attempts != 1 || n.LastStatus == nil || *n.LastStatus != 250 || n.NextAttemptAt != nil ||
		n.StopsAt.Location() != time.UTC || n.StopsAt.Before(time.Now().Add(4*24*time.Hour)) || n.StopsAt.After(time.Now().Add(6*24*time.Hour)) || !n.QueuedAt.Before(first.Notices[0].QueuedAt) {
		t.Fatalf("Alice's notice: %+v", n)
	}
	if _, err = f.db.AccountStopNotices(ctx, carolScope, "", 10); !errors.Is(err, ErrForbidden) {
		t.Fatal("an ordinary account read the notices", err)
	}
	for _, bad := range []struct {
		after string
		limit int
	}{{secure.NewID(), 10}, {"x", 10}, {"", 0}, {"", 101}} {
		if _, err = f.db.AccountStopNotices(ctx, f.scope, bad.after, bad.limit); !errors.Is(err, ErrNoticeInput) {
			t.Fatal("a bad page request was answered", bad, err)
		}
	}

	// A notice the relay refused puts its account in Attention, for
	// account managers only, until the account's stop date changes.
	erin, _ := account("e", "read", "list")
	address(erin, "erin@partner.example")
	used(stamp(erin, `clock_timestamp()-interval '25 days'`))
	if n, err := f.db.TickAccountStopNotices(ctx, f.scope); err != nil || n != 1 {
		t.Fatal("tick for Erin", n, err)
	}
	if j, err = f.db.ClaimAccountStopNotice(ctx, f.scope, time.Minute); err != nil || j.AccountID != erin || j.Superseded {
		t.Fatalf("claim for Erin: %+v %v", j, err)
	}
	refused, rejected := "relay_refused", 550
	if err = f.db.FinishAccountStopNotice(ctx, f.scope, j, AccountStopNoticeOutcome{State: "failed", Status: &rejected, Error: &refused}); err != nil {
		t.Fatal(err)
	}
	section := func(scope Scope) AttentionSection {
		t.Helper()
		a, err := f.db.Attention(ctx, scope, 7*24*time.Hour)
		if err != nil || len(a.Sections) != 11 || a.Sections[10].Kind != "stop_notices_failed" {
			t.Fatal("attention sections", err)
		}
		return a.Sections[10]
	}
	if got := section(f.scope); !got.Visible || len(got.Items) != 1 || got.Items[0].ResourceID != erin || got.Items[0].Label != "Account e" ||
		got.Items[0].Detail != "relay_refused" || !got.Items[0].At.Equal(j.StopsAt) {
		t.Fatalf("failed notice in Attention: %+v", got)
	}
	if got := section(carolScope); got.Visible || len(got.Items) != 0 {
		t.Fatalf("an ordinary account saw failed notices: %+v", got)
	}
	used(stamp(erin, `clock_timestamp()`))
	if got := section(f.scope); len(got.Items) != 0 {
		t.Fatalf("a failed notice stayed after its account was used: %+v", got)
	}

	// The database itself refuses a notice outside the window, even with
	// its exact event, made by a manager.
	mgr, err := f.db.Begin(ctx, f.scope)
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Tx.Rollback(ctx)
	notice := secure.NewID()
	later := time.Now().Add(20 * 24 * time.Hour).UTC().Truncate(time.Microsecond)
	sha := secure.Digest([]byte("carol@partner.example"))
	event, err := mgr.Append(ctx, "AccountStopNoticeDue", notice, map[string]any{"notice_id": notice, "account_id": carol,
		"stops_at": later.Format("2006-01-02T15:04:05.000000Z"), "address_sha256": sha})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = mgr.Tx.Exec(ctx, `INSERT INTO account_stop_notices(tenant_id,partner_id,notice_id,actor_id,stops_at,address_sha256,queued_by,state,created_event_id) VALUES($1,$2,$3,$4,$5,$6,$7,'queued',$8)`,
		f.scope.Tenant, f.scope.Partner, notice, carol, later, sha, mgr.Actor, event); err == nil || !strings.Contains(err.Error(), "inside the warning window") {
		t.Fatal("a notice outside the window was stored", err)
	}
}

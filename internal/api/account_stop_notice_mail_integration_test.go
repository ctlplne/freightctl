//go:build integration && securemailpeer

package api

import (
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/notify"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/jackc/pgx/v5"
)

// TestAccountStopNoticesByMailThroughAStockRelay: with a 30-day unused-
// accounts rule that began 25 days ago and notices 7 days ahead, an account
// manager's worker mails each account with a notice address once, through
// the operator's stock relay (nginx TLS 1.3 and a Python standard-library
// SMTP sink). The notice names that account's label and stop date and
// nothing about any other account; a mailbox the relay refuses is recorded
// failed (550); a second pass mails nothing more.
func TestAccountStopNoticesByMailThroughAStockRelay(t *testing.T) {
	service, scope, _, _ := browserAPI(t, 10*time.Minute)
	ctx := t.Context()
	relay := startSecureRelay(t, t.TempDir())
	private := t.TempDir()
	caRef := filepath.Join(private, "relay-ca.pem")
	if err := os.WriteFile(caRef, relay.caPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	ref, err := secure.ReadSecret(os.Getenv("FREIGHTCTL_TEST_ADMIN_FILE"), 4096)
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(string(ref.Bytes))
	ref.Close()
	if err != nil {
		t.Fatal("admin reference unreadable")
	}
	u.Path = "/" + service.DB.Pool.Config().ConnConfig.Database
	admin, err := pgx.Connect(ctx, u.String())
	if err != nil {
		t.Fatal("fixture admin connection failed")
	}
	defer admin.Close(ctx)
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
	accounts := map[string]string{}
	for label, to := range map[string]string{"Billing robot": "ops@partner.example", "Old supplier": "nobody@partner.example"} {
		id := secure.NewID()
		if _, err = service.DB.ChangeAccount(ctx, scope, "notice-"+id, store.AccountCommand{Operation: "create", ID: id, CredentialHash: secure.Digest([]byte("unused " + id)),
			Policy: &store.AccountPolicy{Label: label, Root: "/", Permissions: []string{"read"}}}); err != nil {
			t.Fatal(err)
		}
		if _, err = service.DB.SetAccountNoticeAddress(ctx, scope, store.AccountNoticeCommand{AccountID: id, Address: to}); err != nil {
			t.Fatal(err)
		}
		accounts[to] = id
	}
	thirty, seven := 30, 7
	if _, err = service.DB.SetAccountInactivity(ctx, scope, store.AccountInactivityCommand{InactiveDays: &thirty}); err != nil {
		t.Fatal(err)
	}
	age(`UPDATE account_activity SET last_used_at=last_used_at-interval '25 days' WHERE actor_id=ANY($1::uuid[])`, []string{accounts["ops@partner.example"], accounts["nobody@partner.example"]})
	age(`UPDATE account_inactivity_policies SET enabled_at=enabled_at-interval '25 days'`)
	if _, err = service.DB.SetAccountNoticeSettings(ctx, scope, store.AccountNoticeSettingsCommand{LeadDays: &seven, Mail: &store.NotificationMail{Address: relay.address,
		ServerName: "relay.corp.example", CAReference: caRef, CASHA256: secure.Digest(relay.caPEM), From: "freightctl@corp.example"}}); err != nil {
		t.Fatal(err)
	}

	w := &notify.NoticeWorker{DB: service.DB, Scope: scope}
	r, err := w.Once(ctx)
	if err != nil || r.Queued != 2 || r.Sent != 1 || r.Failed != 1 || r.Retried != 0 || r.Superseded != 0 {
		t.Fatalf("first pass: %+v %v", r, err)
	}
	messages := relay.messages(t)
	if len(messages) != 1 || len(messages[0].to) != 1 || messages[0].to[0] != "ops@partner.example" || messages[0].from != "freightctl@corp.example" {
		t.Fatalf("the relay kept %d messages: %+v", len(messages), messages)
	}
	msg, body := decodedMail(t, messages[0].raw)
	var notice, stops string
	var status *int
	var state string
	if err = admin.QueryRow(ctx, `SELECT notice_id::text,to_char(stops_at AT TIME ZONE 'UTC','YYYY-MM-DD'),state,last_status FROM account_stop_notices WHERE actor_id=$1`,
		accounts["ops@partner.example"]).Scan(&notice, &stops, &state, &status); err != nil || state != "sent" || status == nil || *status != 250 {
		t.Fatal("the sent notice", state, status, err)
	}
	if msg.Header.Get("Subject") != "freightctl: your account stops on "+stops+" unless used" || msg.Header.Get("Freightctl-Stop-Notice") != notice ||
		!strings.Contains(msg.Header.Get("Message-ID"), notice) || !strings.Contains(body, `"Billing robot"`) || !strings.Contains(body, "before "+stops) ||
		strings.Contains(string(messages[0].raw), "Old supplier") || strings.Contains(string(messages[0].raw), accounts["ops@partner.example"]) || strings.Contains(body, "http") {
		t.Fatalf("notice:\n%s", messages[0].raw)
	}
	if err = admin.QueryRow(ctx, `SELECT state,last_status FROM account_stop_notices WHERE actor_id=$1`, accounts["nobody@partner.example"]).Scan(&state, &status); err != nil ||
		state != "failed" || status == nil || *status != 550 {
		t.Fatal("the refused notice", state, status, err)
	}
	if r, err = w.Once(ctx); err != nil || r.Queued != 0 || r.Sent != 0 || len(relay.messages(t)) != 1 {
		t.Fatalf("second pass: %+v %v", r, err)
	}

	// Where the operator's rules do not lead, and where a name has no address,
	// no relay is asked, and the notice says which of the two it was.
	settings, err := service.DB.AccountNoticeSettingsStatus(ctx, scope)
	if err != nil {
		t.Fatal(err)
	}
	revision := settings.Revision
	for reason, address := range map[string]string{"network_not_allowed": "10.255.255.1:465", "relay_name_unknown": "nobody.invalid:465"} {
		id := secure.NewID()
		if _, err = service.DB.ChangeAccount(ctx, scope, "notice-"+id, store.AccountCommand{Operation: "create", ID: id, CredentialHash: secure.Digest([]byte("unused " + id)),
			Policy: &store.AccountPolicy{Label: reason, Root: "/", Permissions: []string{"read"}}}); err != nil {
			t.Fatal(err)
		}
		if _, err = service.DB.SetAccountNoticeAddress(ctx, scope, store.AccountNoticeCommand{AccountID: id, Address: "ops@partner.example"}); err != nil {
			t.Fatal(err)
		}
		age(`UPDATE account_activity SET last_used_at=last_used_at-interval '25 days' WHERE actor_id=$1`, id)
		set, err := service.DB.SetAccountNoticeSettings(ctx, scope, store.AccountNoticeSettingsCommand{ExpectedRevision: revision, LeadDays: &seven, Mail: &store.NotificationMail{Address: address,
			ServerName: "relay.corp.example", CAReference: caRef, CASHA256: secure.Digest(relay.caPEM), From: "freightctl@corp.example"}})
		if err != nil {
			t.Fatal(reason, err)
		}
		revision = set.Settings.Revision
		if r, err = w.Once(ctx); err != nil || r.Queued != 1 || r.Retried != 1 || r.Sent != 0 || r.Failed != 0 {
			t.Fatalf("%s: %+v %v", reason, r, err)
		}
		page, err := service.DB.AccountStopNotices(ctx, scope, "", 100)
		if err != nil {
			t.Fatal(err)
		}
		at := slices.IndexFunc(page.Notices, func(n store.AccountStopNotice) bool { return n.AccountID == id })
		if at < 0 || page.Notices[at].State != "queued" || page.Notices[at].LastError == nil || *page.Notices[at].LastError != reason || page.Notices[at].LastStatus != nil {
			t.Fatalf("want %s: %+v", reason, page.Notices)
		}
	}
	t.Logf("one notice mailed to its account's address through stock nginx and smtpd (stops %s), one refused with 550 and recorded failed, nothing mailed twice; a relay outside the rules and one without an address are named", stops)
}

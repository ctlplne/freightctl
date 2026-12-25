//go:build integration && securemailpeer

package api

import (
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/notify"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/jackc/pgx/v5"
)

// TestAttentionDigestsByMailThroughAStockRelay: three attention digests of
// one account manager go through the operator's stock relay (nginx TLS 1.3
// and a Python standard-library SMTP sink): one over implicit TLS, one over
// STARTTLS with AUTH PLAIN, and one to a mailbox the relay refuses (550,
// recorded failed). The account's list holds one account the unused-
// accounts rule stopped. Each message carries the count and soonest time,
// never the account's label or ID. Working the same window again sends
// nothing; a revoked digest queues nothing; an empty list sends no mail.
func TestAttentionDigestsByMailThroughAStockRelay(t *testing.T) {
	service, scope, _, _ := browserAPI(t, 10*time.Minute)
	ctx := t.Context()
	relay := startSecureRelay(t, t.TempDir())
	private := t.TempDir()
	write := func(name string, data []byte, mode os.FileMode) string {
		p := filepath.Join(private, name)
		if err := os.WriteFile(p, data, mode); err != nil {
			t.Fatal(err)
		}
		return p
	}
	caRef := write("relay-ca.pem", relay.caPEM, 0o644)
	passwordRef := write("relay.password", []byte(relay.password), 0o600)

	// The fixture database's owner stands in for forty days passing.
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

	// One account the unused-accounts rule stopped: the item the list holds.
	workerID, label := secure.NewID(), "Dormant supplier with a long label"
	if _, err = service.DB.ChangeAccount(ctx, scope, "digest-worker-account", store.AccountCommand{Operation: "create", ID: workerID, CredentialHash: secure.Digest([]byte("dormant " + secure.NewID())),
		Policy: &store.AccountPolicy{Label: label, Root: "/", Permissions: []string{"read"}}}); err != nil {
		t.Fatal(err)
	}
	thirty := 30
	if _, err = service.DB.SetAccountInactivity(ctx, scope, store.AccountInactivityCommand{InactiveDays: &thirty}); err != nil {
		t.Fatal(err)
	}
	age(`UPDATE account_activity SET last_used_at=last_used_at-interval '40 days' WHERE actor_id=$1`, workerID)
	age(`UPDATE account_inactivity_policies SET enabled_at=enabled_at-interval '40 days'`)

	mailTo := func(to, address string, starttls bool) *store.NotificationMail {
		m := &store.NotificationMail{Address: address, ServerName: "relay.corp.example", CAReference: caRef, CASHA256: secure.Digest(relay.caPEM),
			StartTLS: starttls, From: "freightctl@corp.example", To: to}
		if starttls {
			m.User, m.PasswordReference, m.PasswordSHA256 = "svc-files@corp.example", passwordRef, secure.Digest([]byte(relay.password))
		}
		return m
	}
	digests := map[string]string{}
	for to, m := range map[string]*store.NotificationMail{
		"ops@partner.example":    mailTo("ops@partner.example", relay.address, false),
		"audit@partner.example":  mailTo("audit@partner.example", relay.submission, true),
		"nobody@partner.example": mailTo("nobody@partner.example", relay.address, false),
	} {
		d, err := service.DB.CreateAttentionDigest(ctx, scope, store.AttentionDigestInput{ID: secure.NewID(), Mail: m, HorizonSeconds: 86400, EverySeconds: 3600})
		if err != nil {
			t.Fatal(to, err)
		}
		digests[to] = d.ID
	}
	w := &notify.DigestWorker{DB: service.DB, Scope: scope}
	r, err := w.Once(ctx)
	if err != nil || r.Queued != 3 || r.Sent != 2 || r.Failed != 1 || r.Empty != 0 || r.Retried != 0 {
		t.Fatalf("first pass: %+v %v", r, err)
	}
	messages := relay.messages(t)
	if len(messages) != 2 {
		t.Fatalf("the relay kept %d messages, want 2", len(messages))
	}
	runs := map[string]string{}
	for _, m := range messages {
		if len(m.to) != 1 || m.from != "freightctl@corp.example" {
			t.Fatal("envelope", m.from, m.to)
		}
		msg, body := decodedMail(t, m.raw)
		if msg.Header.Get("Subject") != "freightctl: 1 thing needs attention" || !strings.Contains(body, "  Accounts stopping unless used: 1 (soonest ") ||
			!strings.Contains(body, "counts only") || strings.Contains(string(m.raw), label) || strings.Contains(body, label) || strings.Contains(string(m.raw), workerID) {
			t.Fatalf("message to %v:\n%s", m.to, m.raw)
		}
		runs[m.to[0]] = msg.Header.Get("Freightctl-Digest-Run")
		if !strings.Contains(msg.Header.Get("Message-ID"), runs[m.to[0]]) {
			t.Fatal("Message-ID is not the run", msg.Header.Get("Message-ID"))
		}
	}
	if runs["ops@partner.example"] == "" || runs["audit@partner.example"] == "" {
		t.Fatal("recipients", runs)
	}
	state := func(digest string) (string, int, *int, *int) {
		t.Helper()
		var s string
		var attempts int
		var status, items *int
		if err := admin.QueryRow(ctx, `SELECT state,attempts,last_status,items FROM attention_digest_runs WHERE digest_id=$1 ORDER BY window_at DESC LIMIT 1`, digest).Scan(&s, &attempts, &status, &items); err != nil {
			t.Fatal(err)
		}
		return s, attempts, status, items
	}
	if s, a, status, items := state(digests["ops@partner.example"]); s != "sent" || a != 1 || status == nil || *status != 250 || items == nil || *items != 1 {
		t.Fatal("ops run", s, a, status, items)
	}
	if s, a, status, _ := state(digests["nobody@partner.example"]); s != "failed" || a != 1 || status == nil || *status != 550 {
		t.Fatal("refused run", s, a, status)
	}

	// nextWindow stands in for an hour passing: earlier windows move two
	// hours back and each active digest becomes due now.
	nextWindow := func() {
		t.Helper()
		age(`UPDATE attention_digest_runs SET window_at=window_at-interval '2 hours'`)
		age(`UPDATE attention_digests SET next_due_at=clock_timestamp()-interval '1 minute' WHERE state='active'`)
	}

	// Where the operator's rules do not lead, and where a name has no address,
	// no relay is asked, and the digest says which of the two it was.
	for reason, address := range map[string]string{"network_not_allowed": "10.255.255.1:465", "relay_name_unknown": "nobody.invalid:465"} {
		d, err := service.DB.CreateAttentionDigest(ctx, scope, store.AttentionDigestInput{ID: secure.NewID(), Mail: mailTo("ops@partner.example", address, false), HorizonSeconds: 86400, EverySeconds: 3600})
		if err != nil {
			t.Fatal(reason, err)
		}
		r, err := w.Once(ctx)
		if err != nil || r.Queued != 1 || r.Retried != 1 || r.Sent != 0 || r.Failed != 0 {
			t.Fatalf("%s: %+v %v", reason, r, err)
		}
		var said string
		if err = admin.QueryRow(ctx, `SELECT last_error FROM attention_digest_runs WHERE digest_id=$1 AND state='queued' AND last_status IS NULL`, d.ID).Scan(&said); err != nil || said != reason {
			t.Fatalf("the digest says %q, want %q (%v)", said, reason, err)
		}
		if err = service.DB.RevokeAttentionDigest(ctx, scope, d.ID); err != nil {
			t.Fatal(err)
		}
	}

	// The same window again sends nothing.
	if r, err = w.Once(ctx); err != nil || r.Queued != 0 || r.Sent != 0 || len(relay.messages(t)) != 2 {
		t.Fatalf("second pass in the same window: %+v %v", r, err)
	}

	// The next window: a revoked digest queues nothing; the others run.
	if err = service.DB.RevokeAttentionDigest(ctx, scope, digests["ops@partner.example"]); err != nil {
		t.Fatal(err)
	}
	nextWindow()
	if r, err = w.Once(ctx); err != nil || r.Queued != 2 || r.Sent != 1 || r.Failed != 1 || len(relay.messages(t)) != 3 {
		t.Fatalf("next window: %+v %v", r, err)
	}

	// An empty list mails nothing: the stopped account is reactivated.
	if _, err = service.DB.ReactivateAccount(ctx, scope, workerID); err != nil {
		t.Fatal(err)
	}
	nextWindow()
	if r, err = w.Once(ctx); err != nil || r.Queued != 2 || r.Empty != 2 || r.Sent != 0 || len(relay.messages(t)) != 3 {
		t.Fatalf("empty list: %+v %v", r, err)
	}
	if s, _, _, items := state(digests["audit@partner.example"]); s != "nothing_to_report" || items == nil || *items != 0 {
		t.Fatal("empty run", s, items)
	}
	t.Logf("relay kept 3 digests (implicit TLS and STARTTLS with AUTH PLAIN, %d sign-ins) carrying counts only; nobody@ refused with 550 and recorded failed; the same window sent nothing again; a revoked digest queued nothing; an empty list mailed nothing", relay.signIns.Load())
}

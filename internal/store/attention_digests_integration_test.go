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

// TestAttentionDigestsQueueOneRunPerWindowAndRecordOutcomesUnderTheFence
// proves on real PostgreSQL that an attention digest is made only by an
// outbound-connection manager with a valid relay, queues exactly one run
// per due window without backfilling missed ones, records each outcome
// under the claim's fence with its event, supersedes a run whose digest was
// revoked, and that the database refuses forged runs, rewound schedules and
// outcomes without their events.
func TestAttentionDigestsQueueOneRunPerWindowAndRecordOutcomesUnderTheFence(t *testing.T) {
	f := newBrowserFixture(t)
	ctx := f.ctx
	admin, err := connect(ctx, f.adminPath)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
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
	mail := &NotificationMail{Address: "127.0.0.1:2525", ServerName: "relay.freightctl.test", CAReference: "/etc/freightctl/relay-ca.pem", CASHA256: strings.Repeat("a", 64),
		From: "freightctl@corp.example", To: "ops@partner.example"}
	in := AttentionDigestInput{ID: secure.NewID(), Mail: mail, HorizonSeconds: 86400, EverySeconds: 3600}
	readerHash := secure.Digest([]byte("digest reader " + secure.NewID()))
	readerID := secure.NewID()
	if _, err = f.db.ChangeAccount(ctx, f.scope, "digest-reader", AccountCommand{Operation: "create", ID: readerID, CredentialHash: readerHash,
		Policy: &AccountPolicy{Label: "reader", Root: "/", Permissions: []string{"read", "list"}}}); err != nil {
		t.Fatal(err)
	}
	reader := Scope{Tenant: f.scope.Tenant, Partner: f.scope.Partner, TokenHash: readerHash}

	// Malformed digests and a caller who may not configure a relay.
	badMail := *mail
	badMail.To = "not an address"
	for name, bad := range map[string]AttentionDigestInput{
		"relay":   {ID: secure.NewID(), Mail: &badMail, HorizonSeconds: 86400, EverySeconds: 3600},
		"horizon": {ID: secure.NewID(), Mail: mail, HorizonSeconds: 3599, EverySeconds: 3600},
		"cadence": {ID: secure.NewID(), Mail: mail, HorizonSeconds: 86400, EverySeconds: 1800},
		"id":      {ID: "digest", Mail: mail, HorizonSeconds: 86400, EverySeconds: 3600},
	} {
		if _, err = f.db.CreateAttentionDigest(ctx, f.scope, bad); !errors.Is(err, ErrDigestInput) {
			t.Fatal(name, err)
		}
	}
	if _, err = f.db.CreateAttentionDigest(ctx, reader, AttentionDigestInput{ID: secure.NewID(), Mail: mail, HorizonSeconds: 86400, EverySeconds: 3600}); !errors.Is(err, ErrForbidden) {
		t.Fatal("a reader configured a relay", err)
	}
	d, err := f.db.CreateAttentionDigest(ctx, f.scope, in)
	if err != nil || d.State != "active" || d.To != "ops@partner.example" || time.Since(d.NextDueAt) > time.Minute || time.Until(d.NextDueAt) > 0 {
		t.Fatal("create", d, err)
	}
	if again, err := f.db.CreateAttentionDigest(ctx, f.scope, in); err != nil || again.ID != in.ID {
		t.Fatal("replay", again, err)
	}
	changed := in
	changed.EverySeconds = 7200
	if _, err = f.db.CreateAttentionDigest(ctx, f.scope, changed); !errors.Is(err, ErrConflict) {
		t.Fatal("a different digest under the same id", err)
	}

	// The first window is due at once: one run, then the next window.
	if n, err := f.db.TickAttentionDigests(ctx, f.scope); err != nil || n != 1 {
		t.Fatal("first tick", n, err)
	}
	if n, err := f.db.TickAttentionDigests(ctx, f.scope); err != nil || n != 0 {
		t.Fatal("a second tick in the same window queued again", n, err)
	}
	list, err := f.db.AttentionDigests(ctx, f.scope)
	if err != nil || len(list) != 1 || len(list[0].Runs) != 1 || list[0].Runs[0].State != "queued" || !list[0].NextDueAt.Equal(d.NextDueAt.Add(time.Hour)) {
		t.Fatal("after the first tick", list, err)
	}

	// A second digest idle for ten hours queues one run, not ten, and moves
	// to its first window after now.
	b := AttentionDigestInput{ID: secure.NewID(), Mail: mail, HorizonSeconds: 7200, EverySeconds: 3600}
	if _, err = f.db.CreateAttentionDigest(ctx, f.scope, b); err != nil {
		t.Fatal(err)
	}
	age(`UPDATE attention_digests SET next_due_at=next_due_at-interval '10 hours' WHERE digest_id=$1`, b.ID)
	if n, err := f.db.TickAttentionDigests(ctx, f.scope); err != nil || n != 1 {
		t.Fatal("tick after ten idle hours", n, err)
	}
	var runsB int
	var nextB time.Time
	if err = admin.QueryRow(ctx, `SELECT (SELECT count(*) FROM attention_digest_runs WHERE digest_id=$1),next_due_at FROM attention_digests WHERE digest_id=$1`, b.ID).Scan(&runsB, &nextB); err != nil ||
		runsB != 1 || !nextB.After(time.Now()) || nextB.After(time.Now().Add(time.Hour)) {
		t.Fatal("backfill or wrong next window", runsB, nextB, err)
	}

	// Claims take the oldest due run under a fence; outcomes need it.
	first, err := f.db.ClaimAttentionDigest(ctx, f.scope, time.Minute)
	if err != nil || first.Fence != 1 || first.Superseded || first.Mail.To != "ops@partner.example" {
		t.Fatal("claim", first, err)
	}
	second, err := f.db.ClaimAttentionDigest(ctx, f.scope, time.Minute)
	if err != nil || second.RunID == first.RunID {
		t.Fatal("second claim", second, err)
	}
	if _, err = f.db.ClaimAttentionDigest(ctx, f.scope, time.Minute); !errors.Is(err, ErrNotFound) {
		t.Fatal("a leased run was claimed again", err)
	}
	zero := 0
	if err = f.db.FinishAttentionDigest(ctx, f.scope, first, AttentionDigestOutcome{State: "nothing_to_report", Items: &zero}); err != nil {
		t.Fatal("nothing to report", err)
	}
	if err = f.db.FinishAttentionDigest(ctx, f.scope, first, AttentionDigestOutcome{State: "nothing_to_report", Items: &zero}); !errors.Is(err, ErrConflict) {
		t.Fatal("a finished run was finished again", err)
	}
	unanswered, retry := "relay_unanswered", time.Now().Add(time.Hour)
	if err = f.db.FinishAttentionDigest(ctx, f.scope, second, AttentionDigestOutcome{State: "queued", Error: &unanswered, RetryAt: &retry}); err != nil {
		t.Fatal("retry", err)
	}
	if _, err = f.db.ClaimAttentionDigest(ctx, f.scope, time.Minute); !errors.Is(err, ErrNotFound) {
		t.Fatal("a run waiting to retry was claimed early", err)
	}

	// Revoked, its queued run is superseded rather than sent.
	if err = f.db.RevokeAttentionDigest(ctx, f.scope, b.ID); err != nil {
		t.Fatal(err)
	}
	age(`UPDATE attention_digest_runs SET next_attempt_at=clock_timestamp()-interval '1 second' WHERE digest_id=$1`, b.ID)
	stale, err := f.db.ClaimAttentionDigest(ctx, f.scope, time.Minute)
	if err != nil || stale.DigestID != b.ID || !stale.Superseded {
		t.Fatal("the revoked digest's run is not superseded", stale, err)
	}
	if err = f.db.FinishAttentionDigest(ctx, f.scope, stale, AttentionDigestOutcome{State: "superseded"}); err != nil {
		t.Fatal(err)
	}
	if n, err := f.db.TickAttentionDigests(ctx, f.scope); err != nil || n != 0 {
		t.Fatal("a revoked digest queued a window", n, err)
	}

	// A fresh window for the first digest, so a queued run exists to forge.
	age(`UPDATE attention_digests SET next_due_at=clock_timestamp()-interval '1 minute' WHERE digest_id=$1`, in.ID)
	if n, err := f.db.TickAttentionDigests(ctx, f.scope); err != nil || n != 1 {
		t.Fatal("a fresh window", n, err)
	}

	// The database refuses forged writes beside a valid control.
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
	var ownerID string
	if err = admin.QueryRow(ctx, `SELECT owner_actor_id::text FROM attention_digests WHERE digest_id=$1`, in.ID).Scan(&ownerID); err != nil {
		t.Fatal(err)
	}
	for name, attempt := range map[string]func() error{
		"another account queues the owner's window": func() error {
			return forge(readerID, `INSERT INTO attention_digest_runs(tenant_id,partner_id,run_id,digest_id,window_at,state,created_event_id) SELECT tenant_id,partner_id,gen_random_uuid(),digest_id,next_due_at,'queued',created_event_id FROM attention_digests WHERE digest_id=$1`, in.ID)
		},
		"a window queued without its event": func() error {
			return forge(ownerID, `INSERT INTO attention_digest_runs(tenant_id,partner_id,run_id,digest_id,window_at,state,created_event_id) SELECT tenant_id,partner_id,gen_random_uuid(),digest_id,next_due_at,'queued',created_event_id FROM attention_digests WHERE digest_id=$1`, in.ID)
		},
		"a schedule rewound": func() error {
			return forge(ownerID, `UPDATE attention_digests SET next_due_at=next_due_at-interval '1 hour' WHERE digest_id=$1`, in.ID)
		},
		"a cadence changed": func() error {
			return forge(ownerID, `UPDATE attention_digests SET every_seconds=86400 WHERE digest_id=$1`, in.ID)
		},
		"an outcome without its event": func() error {
			return forge(ownerID, `UPDATE attention_digest_runs SET state='sent',attempts=attempts+1,last_status=250,items=3,outcome_event_id=created_event_id WHERE digest_id=$1 AND state='queued'`, in.ID)
		},
		"a deleted run": func() error {
			return forge(ownerID, `DELETE FROM attention_digest_runs WHERE digest_id=$1`, in.ID)
		},
	} {
		var refusal *pgconn.PgError
		if err := attempt(); !errors.As(err, &refusal) || (refusal.Code != "42501" && refusal.Code != "23514" && refusal.Code != "23503") {
			t.Fatal("database did not refuse", name, err)
		}
	}
	// The same harness lets the owner read its own runs.
	if err = forge(ownerID, `SELECT 1 FROM attention_digest_runs WHERE digest_id=$1`, in.ID); err != nil {
		t.Fatal("valid control", err)
	}
}

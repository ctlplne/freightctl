//go:build integration

package store

import (
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
)

// TestPartnerAutomationPausesAndDrains: an account manager pauses the
// partner's automation and resumes it; while paused every transaction of
// the partner sees the pause, and the manager's drain count sees another
// account's delivery in flight, then waiting for a person once it is
// ambiguous. Only account managers pause, resume or count, and a pause is
// kept as written even when the application is bypassed.
func TestPartnerAutomationPausesAndDrains(t *testing.T) {
	ctx, adminPath, runtimePath, passwordPath := migrationDatabase(t)
	if err := Migrate(ctx, adminPath, passwordPath); err != nil {
		t.Fatal(err)
	}
	account := func(scope Scope, permissions []string) Scope {
		t.Helper()
		tokenPath := filepath.Join(t.TempDir(), "token")
		if err := secure.WriteToken(tokenPath); err != nil {
			t.Fatal(err)
		}
		var err error
		if permissions == nil {
			err = Provision(ctx, adminPath, scope.Tenant, scope.Partner, tokenPath)
		} else {
			err = ProvisionPolicy(ctx, adminPath, scope.Tenant, scope.Partner, tokenPath, permissions, "/")
		}
		if err != nil {
			t.Fatal(err)
		}
		secret, err := secure.ReadSecret(tokenPath, 64)
		if err != nil {
			t.Fatal(err)
		}
		defer secret.Close()
		scope.TokenHash = secure.Digest(secret.Bytes)
		return scope
	}
	manager := account(Scope{Tenant: secure.NewID(), Partner: secure.NewID()}, nil)
	operator := account(Scope{Tenant: manager.Tenant, Partner: manager.Partner}, []string{"read", "write", "list", "deliver"})
	db, err := Open(ctx, runtimePath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Pool.Close()

	// The operator's own delivery, queued: work under way.
	tx, err := db.Begin(ctx, operator)
	if err != nil {
		t.Fatal(err)
	}
	file := &File{ID: secure.NewID(), Size: 3, SHA256: secure.Digest([]byte("abc")), Policy: "integrity-only-v1"}
	if err = tx.Accept(ctx, "file", Meaning(file.Size, file.SHA256), file); err != nil {
		t.Fatal(err)
	}
	now, err := tx.DatabaseTime(ctx)
	if err != nil {
		t.Fatal(err)
	}
	d := &Delivery{ID: secure.NewID(), FileID: file.ID, Definition: json.RawMessage(`{"schema_version":1}`), DefinitionHash: secure.Digest([]byte("fixture")),
		State: "draft", Revision: 1, NextAt: now, Observation: json.RawMessage(`{}`)}
	if err = tx.SaveDelivery(ctx, d, 0); err != nil {
		t.Fatal(err)
	}
	if err = tx.DeliveryReceipt(ctx, "create", d.DefinitionHash, d); err != nil {
		t.Fatal(err)
	}
	if err = tx.Tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	// The same transitions a delivery worker makes: a leased staging
	// attempt, then publishing, then an outcome nobody can confirm.
	move := func(next string) {
		t.Helper()
		tx, err := db.Begin(ctx, operator)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Tx.Rollback(ctx)
		got, err := tx.Delivery(ctx, d.ID, true)
		if err != nil {
			t.Fatal(err)
		}
		previous := got.Revision
		got.Revision++
		got.State = next
		switch next {
		case "staging":
			now, err := tx.DatabaseTime(ctx)
			if err != nil {
				t.Fatal(err)
			}
			until := now.Add(20 * time.Second) // a lease is at most 31 seconds
			got.LeaseUntil, got.LeaseOwner = &until, secure.NewID()
			got.Fence++
			got.Attempts++
		case "ambiguous":
			got.LeaseUntil, got.LeaseOwner = nil, ""
		}
		if err = tx.SaveDelivery(ctx, got, previous); err != nil {
			t.Fatal(next, err)
		}
		if err = tx.Tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}
	move("queued")

	status := func(scope Scope) *PartnerAutomation {
		t.Helper()
		s, err := db.PartnerAutomationStatus(ctx, scope)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	if s := status(operator); s.Paused || s.Drain != nil || s.ManagerView || s.Pause != nil {
		t.Fatalf("operator view before any pause %+v", s)
	}
	if s := status(manager); !s.ManagerView || s.Drain == nil || s.Drain.InFlight.Deliveries != 1 || s.Drain.Drained {
		t.Fatalf("manager drain with another account's delivery queued %+v %+v", s, s.Drain)
	}

	if _, err = db.PausePartnerAutomation(ctx, operator, "pause-by-operator", "cut-over"); !errors.Is(err, ErrForbidden) {
		t.Fatal("an ordinary account paused automation", err)
	}
	for _, reason := range []string{"", "two\nlines", " padded"} {
		if _, err = db.PausePartnerAutomation(ctx, manager, "pause-bad", reason); !errors.Is(err, ErrAutomationInput) {
			t.Fatal("reason", reason, err)
		}
	}
	pause, err := db.PausePartnerAutomation(ctx, manager, "pause-cutover", "acme cut-over")
	if err != nil || !pause.InForceNow || pause.Replayed || pause.ID != AutomationPauseID(manager.Tenant, manager.Partner, "pause-cutover") {
		t.Fatal("pause", pause, err)
	}
	if again, err := db.PausePartnerAutomation(ctx, manager, "pause-cutover", "acme cut-over"); err != nil || !again.Replayed || again.ID != pause.ID {
		t.Fatal("pausing again with the key", again, err)
	}
	if _, err = db.PausePartnerAutomation(ctx, manager, "pause-cutover", "another reason"); !errors.Is(err, ErrConflict) {
		t.Fatal("the key with another reason", err)
	}
	if _, err = db.PausePartnerAutomation(ctx, manager, "pause-second", "second"); !errors.Is(err, ErrState) {
		t.Fatal("a second pause while one is in force", err)
	}
	// Every transaction of the partner sees the pause; the operator sees
	// it in the status too, without the drain count.
	optx, err := db.Begin(ctx, operator)
	if err != nil {
		t.Fatal(err)
	}
	paused, err := optx.AutomationPaused(ctx)
	optx.Tx.Rollback(ctx)
	if err != nil || !paused {
		t.Fatal("the operator's transaction did not see the pause", err)
	}
	if s := status(operator); !s.Paused || s.Pause == nil || s.Pause.ID != pause.ID || s.Drain != nil {
		t.Fatalf("operator view while paused %+v", s)
	}
	// The delivery drains into one waiting for a person.
	move("staging")
	move("publishing")
	move("ambiguous")
	if s := status(manager); s.Drain.InFlight.Deliveries != 0 || s.Drain.Attention.Deliveries != 1 || !s.Drain.Drained {
		t.Fatalf("drain after the delivery became ambiguous %+v", s.Drain)
	}
	// The drain count is for account managers of the caller's own partner.
	optx, err = db.Begin(ctx, operator)
	if err != nil {
		t.Fatal(err)
	}
	var raw []byte
	err = optx.Tx.QueryRow(ctx, `SELECT freightctl_partner_drain($1,$2)`, operator.Tenant, operator.Partner).Scan(&raw)
	optx.Tx.Rollback(ctx)
	if err == nil {
		t.Fatal("an ordinary account counted the partner's work")
	}
	mtx, err := db.Begin(ctx, manager)
	if err != nil {
		t.Fatal(err)
	}
	err = mtx.Tx.QueryRow(ctx, `SELECT freightctl_partner_drain($1,$2)`, secure.NewID(), manager.Partner).Scan(&raw)
	mtx.Tx.Rollback(ctx)
	if err == nil {
		t.Fatal("a manager counted another tenant's work")
	}

	if _, err = db.ResumePartnerAutomation(ctx, operator, pause.ID); !errors.Is(err, ErrForbidden) {
		t.Fatal("an ordinary account resumed automation", err)
	}
	resumed, err := db.ResumePartnerAutomation(ctx, manager, pause.ID)
	if err != nil || resumed.InForceNow || resumed.ResumedAt == nil || resumed.Replayed {
		t.Fatal("resume", resumed, err)
	}
	if again, err := db.ResumePartnerAutomation(ctx, manager, pause.ID); err != nil || !again.Replayed {
		t.Fatal("resuming again", again, err)
	}
	if s := status(operator); s.Paused || s.Pause == nil || s.Pause.ID != pause.ID || s.Pause.ResumedAt == nil {
		t.Fatalf("after resuming %+v", s)
	}
	second, err := db.PausePartnerAutomation(ctx, manager, "pause-second", "second")
	if err != nil || !second.InForceNow {
		t.Fatal("a new pause after resuming", second, err)
	}

	// An administrator session bypassing freightctl cannot edit, remove or
	// forge a pause, and the drain reader is still isolated.
	admin, err := connect(ctx, adminPath)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	for _, sql := range []string{
		`UPDATE partner_automation_pauses SET reason='edited' WHERE pause_id=$1`,
		`DELETE FROM partner_automation_pauses WHERE pause_id=$1`,
		`INSERT INTO partner_automation_pauses(tenant_id,partner_id,pause_id,reason,paused_by,paused_event_id)
			SELECT tenant_id,partner_id,gen_random_uuid(),'forged',paused_by,paused_event_id FROM partner_automation_pauses WHERE pause_id=$1`,
	} {
		if _, err = admin.Exec(ctx, sql, pause.ID); err == nil {
			t.Fatal("PostgreSQL accepted", strings.Fields(sql)[0])
		}
	}
	var safe bool
	if err = admin.QueryRow(ctx, `SELECT freightctl_drain_reader_safe()`).Scan(&safe); err != nil || !safe {
		t.Fatal("the drain reader is not isolated", err)
	}
	t.Logf("a manager paused and resumed the partner's automation; every transaction saw the pause; the drain count saw another account's delivery in flight, then waiting for a person; ordinary accounts and other tenants were refused; bypassing edits were refused")
}

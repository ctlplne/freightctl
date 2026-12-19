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

// TestMigrationFreezeWindowsRefuseCutOvers: an account manager declares a
// freeze window for the partner; while it is in force no wave is cut over,
// by the store's own check or, when that is bypassed, by PostgreSQL. A
// rollback is still allowed, an upcoming window does not block, and
// cancelling ends the freeze. Every account reads the windows; only account
// managers change them, and a window is kept as declared.
func TestMigrationFreezeWindowsRefuseCutOvers(t *testing.T) {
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
	operator := account(Scope{Tenant: manager.Tenant, Partner: manager.Partner}, []string{"read", "write", "list"})
	db, err := Open(ctx, runtimePath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Pool.Close()
	wave := func(target, report string) string {
		t.Helper()
		manifest := secure.Digest([]byte(target))
		w, err := db.RecordMigrationWave(ctx, operator, MigrationWave{ID: secure.NewID(), SourceAddress: "127.0.0.1:2022", SourceUser: "acme",
			SourceHost: "SHA256:" + strings.Repeat("Q", 43), SourceRoot: "/", Target: target, ManifestSHA256: manifest, Copied: 1, Bytes: 1})
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err = db.RecordMigrationComparison(ctx, operator, manifest, MigrationComparison{Wave: w.ID, Purpose: "cut_over", ReportSHA256: report,
			Identical: 1, CheckedAt: time.Now()}, nil); err != nil {
			t.Fatal(err)
		}
		return w.ID
	}
	// Wave B is in effect before any freeze; wave A waits for its cut-over.
	b := wave("/migrated/b", strings.Repeat("b", 64))
	if _, err = db.CutOverMigrationWave(ctx, operator, b, strings.Repeat("b", 64)); err != nil {
		t.Fatal(err)
	}
	a := wave("/migrated/a", strings.Repeat("a", 64))

	now := time.Now().UTC().Truncate(time.Second)
	if _, err = db.DeclareMigrationFreeze(ctx, operator, "freeze-by-operator", now, now.Add(time.Hour), "month-end close"); !errors.Is(err, ErrForbidden) {
		t.Fatal("an ordinary account declared a freeze", err)
	}
	for name, bad := range map[string][3]any{
		"ends before it starts":  {now, now.Add(-time.Minute), "monthEnd"},
		"longer than 90 days":    {now, now.Add(91 * 24 * time.Hour), "monthEnd"},
		"fractional seconds":     {now.Add(time.Millisecond), now.Add(time.Hour), "monthEnd"},
		"an empty reason":        {now, now.Add(time.Hour), ""},
		"a line break in reason": {now, now.Add(time.Hour), "monthEnd\nnow"},
		"already over":           {now.Add(-2 * time.Hour), now.Add(-time.Hour), "monthEnd"},
	} {
		if _, err = db.DeclareMigrationFreeze(ctx, manager, "freeze-bad", bad[0].(time.Time), bad[1].(time.Time), bad[2].(string)); !errors.Is(err, ErrMigrationFreezeInput) {
			t.Fatal(name, err)
		}
	}
	monthEnd, err := db.DeclareMigrationFreeze(ctx, manager, "freeze-monthEnd", now.Add(-time.Minute), now.Add(time.Hour), "month-end close")
	if err != nil || monthEnd.State != "in_force" || monthEnd.ID != MigrationFreezeID(manager.Tenant, manager.Partner, "freeze-monthEnd") || monthEnd.Replayed {
		t.Fatalf("declared window %+v %v", monthEnd, err)
	}
	if again, err := db.DeclareMigrationFreeze(ctx, manager, "freeze-monthEnd", now.Add(-time.Minute), now.Add(time.Hour), "month-end close"); err != nil || !again.Replayed || again.ID != monthEnd.ID {
		t.Fatal("a repeated declaration", again, err)
	}
	if _, err = db.DeclareMigrationFreeze(ctx, manager, "freeze-monthEnd", now.Add(-time.Minute), now.Add(2*time.Hour), "month-end close"); !errors.Is(err, ErrConflict) {
		t.Fatal("the same key with other dates", err)
	}
	later, err := db.DeclareMigrationFreeze(ctx, manager, "freeze-later", now.Add(48*time.Hour), now.Add(72*time.Hour), "holiday")
	if err != nil || later.State != "upcoming" {
		t.Fatal("an upcoming window", later, err)
	}

	// The copying account sees the windows and is refused by name.
	page, err := db.MigrationFreezeWindows(ctx, operator, "", 1)
	if err != nil || len(page.Windows) != 1 || page.Windows[0].ID != later.ID || page.Next != later.ID {
		t.Fatalf("first page %+v %v", page, err)
	}
	if page, err = db.MigrationFreezeWindows(ctx, operator, page.Next, 1); err != nil || len(page.Windows) != 1 || page.Windows[0].ID != monthEnd.ID || page.Next != "" {
		t.Fatalf("second page %+v %v", page, err)
	}
	var frozen *MigrationFrozenError
	if _, err = db.CutOverMigrationWave(ctx, operator, a, strings.Repeat("a", 64)); !errors.Is(err, ErrMigrationFrozen) || !errors.As(err, &frozen) ||
		frozen.Window.ID != monthEnd.ID || !strings.Contains(err.Error(), monthEnd.EndsAt.Format(time.RFC3339)) {
		t.Fatal("a cut-over during the freeze", err)
	}
	// Bypassing the store's check, PostgreSQL refuses the cut-over itself.
	tx, err := db.Begin(ctx, operator)
	if err != nil {
		t.Fatal(err)
	}
	event, err := tx.Append(ctx, "MigrationWaveCutOver", a, map[string]string{"wave_id": a, "comparison_sha256": strings.Repeat("a", 64)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Tx.Exec(ctx, `UPDATE migration_waves SET state='cut_over',comparison_sha256=$2,cut_over_event_id=$3 WHERE wave_id=$1`, a, strings.Repeat("a", 64), event); err == nil ||
		!strings.Contains(err.Error(), "freeze window") {
		t.Fatal("PostgreSQL cut a wave over during a freeze", err)
	}
	tx.Tx.Rollback(ctx)
	if w, err := db.MigrationWaveStatus(ctx, operator, a); err != nil || w.State != "copied" {
		t.Fatal("the refused cut-over changed the wave", w, err)
	}
	// Moving back stays allowed during a freeze.
	if w, err := db.RollBackMigrationWave(ctx, operator, b, 0, strings.Repeat("e", 64)); err != nil || w.State != "rolled_back" {
		t.Fatal("a rollback during the freeze", w, err)
	}

	// Cancelling ends the freeze; the upcoming window does not block.
	if _, err = db.CancelMigrationFreeze(ctx, operator, monthEnd.ID); !errors.Is(err, ErrForbidden) {
		t.Fatal("an ordinary account cancelled a freeze", err)
	}
	cancelled, err := db.CancelMigrationFreeze(ctx, manager, monthEnd.ID)
	if err != nil || cancelled.State != "cancelled" || cancelled.CancelledAt == nil || cancelled.Replayed {
		t.Fatal("cancelling", cancelled, err)
	}
	if again, err := db.CancelMigrationFreeze(ctx, manager, monthEnd.ID); err != nil || !again.Replayed || again.State != "cancelled" {
		t.Fatal("cancelling again", again, err)
	}
	if w, err := db.CutOverMigrationWave(ctx, operator, a, strings.Repeat("a", 64)); err != nil || w.State != "cut_over" {
		t.Fatal("a cut-over after the freeze was cancelled", w, err)
	}

	// A window that has ended cannot be cancelled.
	brief, err := db.DeclareMigrationFreeze(ctx, manager, "freeze-brief", time.Now().UTC().Truncate(time.Second), time.Now().UTC().Truncate(time.Second).Add(2*time.Second), "brief")
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Until(brief.EndsAt.Add(200 * time.Millisecond)))
	if _, err = db.CancelMigrationFreeze(ctx, manager, brief.ID); !errors.Is(err, ErrState) {
		t.Fatal("cancelling an ended window", err)
	}

	// An administrator session bypassing freightctl cannot edit, remove or
	// forge a window.
	admin, err := connect(ctx, adminPath)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	for _, sql := range []string{
		`UPDATE migration_freeze_windows SET reason='edited' WHERE window_id=$1`,
		`UPDATE migration_freeze_windows SET ends_at=ends_at+interval '1 day' WHERE window_id=$1`,
		`DELETE FROM migration_freeze_windows WHERE window_id=$1`,
		`INSERT INTO migration_freeze_windows(tenant_id,partner_id,window_id,starts_at,ends_at,reason,declared_by,declared_event_id)
			SELECT tenant_id,partner_id,gen_random_uuid(),date_trunc('second',now()),date_trunc('second',now())+interval '1 hour','forged',declared_by,declared_event_id
			FROM migration_freeze_windows WHERE window_id=$1`,
	} {
		if _, err = admin.Exec(ctx, sql, later.ID); err == nil {
			t.Fatal("PostgreSQL accepted", strings.Fields(sql)[0])
		}
	}
	t.Logf("a freeze window refused a cut-over by name and in PostgreSQL, allowed a rollback, and ended when cancelled; only account managers changed windows, and every change outside freightctl was refused")
}

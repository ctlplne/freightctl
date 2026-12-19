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

// TestMigrationComparisonsAreFiledWithTheirWave: every comparison of a wave
// is recorded once with all its differences, read back newest first in
// pages with its differences in report order, private to the account that
// copied the wave, and kept as recorded even when the application is
// bypassed. A wave is cut over only on a recorded cut-over comparison that
// found every file identical.
func TestMigrationComparisonsAreFiledWithTheirWave(t *testing.T) {
	ctx, adminPath, runtimePath, passwordPath := migrationDatabase(t)
	if err := Migrate(ctx, adminPath, passwordPath); err != nil {
		t.Fatal(err)
	}
	account := func(scope Scope) Scope {
		t.Helper()
		tokenPath := filepath.Join(t.TempDir(), "token")
		if err := secure.WriteToken(tokenPath); err != nil {
			t.Fatal(err)
		}
		if err := Provision(ctx, adminPath, scope.Tenant, scope.Partner, tokenPath); err != nil {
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
	scope := account(Scope{Tenant: secure.NewID(), Partner: secure.NewID()})
	other := account(Scope{Tenant: scope.Tenant, Partner: scope.Partner})
	db, err := Open(ctx, runtimePath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Pool.Close()
	manifest := strings.Repeat("1", 64)
	wave, err := db.RecordMigrationWave(ctx, scope, MigrationWave{ID: secure.NewID(), SourceAddress: "127.0.0.1:2022", SourceUser: "acme",
		SourceHost: "SHA256:" + strings.Repeat("Q", 43), SourceRoot: "/", Target: "/migrated/acme", ManifestSHA256: manifest, Copied: 5, Bytes: 50})
	if err != nil {
		t.Fatal(err)
	}
	checked := time.Now().UTC().Truncate(time.Microsecond)
	first := MigrationComparison{Wave: wave.ID, Purpose: "check", ReportSHA256: strings.Repeat("a", 64), Identical: 3, SourceChanged: 1, NewAtSource: 1, NotCopied: 1, CheckedAt: checked}
	differences := []MigrationDifference{
		{Path: "new\nline.csv", Status: "new_at_source"},
		{Path: "reports/a.csv", Status: "source_changed", Source: strings.Repeat("b", 64), Copied: strings.Repeat("c", 64)},
		{Path: "reports/refused.bin", Status: "not_copied"},
	}
	recorded, replayed, err := db.RecordMigrationComparison(ctx, scope, manifest, first, differences)
	if err != nil || replayed || recorded.ID != MigrationComparisonID(wave.ID, first.ReportSHA256) || recorded.Purpose != "check" || recorded.Identical != 3 ||
		recorded.Differences() != 3 || !recorded.CheckedAt.Equal(checked) || recorded.RecordedAt.IsZero() {
		t.Fatalf("first comparison %+v %v %v", recorded, replayed, err)
	}
	again, replayed, err := db.RecordMigrationComparison(ctx, scope, manifest, first, differences)
	if err != nil || !replayed || again.ID != recorded.ID || !again.RecordedAt.Equal(recorded.RecordedAt) {
		t.Fatalf("replay %+v %v %v", again, replayed, err)
	}
	asCutOver := first
	asCutOver.Purpose = "cut_over"
	if _, _, err = db.RecordMigrationComparison(ctx, scope, manifest, asCutOver, differences); !errors.Is(err, ErrConflict) {
		t.Fatal("the same report under another purpose", err)
	}
	if _, _, err = db.RecordMigrationComparison(ctx, scope, strings.Repeat("2", 64), first, differences); !errors.Is(err, ErrConflict) {
		t.Fatal("another manifest", err)
	}
	unknown := first
	unknown.Wave = secure.NewID()
	if _, _, err = db.RecordMigrationComparison(ctx, scope, manifest, unknown, differences); !errors.Is(err, ErrNotFound) {
		t.Fatal("unknown wave", err)
	}
	for name, bad := range map[string][]MigrationDifference{
		"one difference missing":          differences[:2],
		"a changed file without its new":  {differences[0], {Path: "reports/a.csv", Status: "source_changed", Copied: strings.Repeat("c", 64)}, differences[2]},
		"a new file with a copied digest": {{Path: "new.csv", Status: "new_at_source", Copied: strings.Repeat("c", 64)}, differences[1], differences[2]},
		"an empty path":                   {{Path: "", Status: "new_at_source"}, differences[1], differences[2]},
		"a path that is not UTF-8":        {{Path: "bad\xff", Status: "new_at_source"}, differences[1], differences[2]},
	} {
		changed := first
		changed.ReportSHA256 = strings.Repeat("f", 64)
		if _, _, err = db.RecordMigrationComparison(ctx, scope, manifest, changed, bad); !errors.Is(err, ErrMigrationComparisonInput) {
			t.Fatal(name, err)
		}
	}

	// A cut-over needs a recorded cut-over comparison that found nothing
	// different: not a check, not one with differences, not an unrecorded
	// digest.
	clean := MigrationComparison{Wave: wave.ID, Purpose: "check", ReportSHA256: strings.Repeat("d", 64), Identical: 5, CheckedAt: checked.Add(time.Minute)}
	if _, _, err = db.RecordMigrationComparison(ctx, scope, manifest, clean, nil); err != nil {
		t.Fatal(err)
	}
	unclean := MigrationComparison{Wave: wave.ID, Purpose: "cut_over", ReportSHA256: strings.Repeat("e", 64), Identical: 4, GoneFromSource: 1, CheckedAt: checked.Add(2 * time.Minute)}
	if _, _, err = db.RecordMigrationComparison(ctx, scope, manifest, unclean, []MigrationDifference{{Path: "gone.csv", Status: "gone_from_source", Copied: strings.Repeat("c", 64)}}); err != nil {
		t.Fatal(err)
	}
	for name, digest := range map[string]string{"a check": clean.ReportSHA256, "a cut-over comparison with a difference": unclean.ReportSHA256,
		"an unrecorded digest": strings.Repeat("9", 64)} {
		if _, err = db.CutOverMigrationWave(ctx, scope, wave.ID, digest); err == nil {
			t.Fatal("cut over on", name)
		}
	}
	if w, err := db.MigrationWaveStatus(ctx, scope, wave.ID); err != nil || w.State != "copied" {
		t.Fatal("refused cut-overs changed the wave", w, err)
	}
	final := MigrationComparison{Wave: wave.ID, Purpose: "cut_over", ReportSHA256: strings.Repeat("7", 64), Identical: 5, CheckedAt: checked.Add(3 * time.Minute)}
	if _, _, err = db.RecordMigrationComparison(ctx, scope, manifest, final, nil); err != nil {
		t.Fatal(err)
	}
	if w, err := db.CutOverMigrationWave(ctx, scope, wave.ID, final.ReportSHA256); err != nil || w.State != "cut_over" || w.ComparisonSHA256 != final.ReportSHA256 {
		t.Fatal("cut over on a recorded identical comparison", w, err)
	}

	// Newest first in pages; differences in report order in pages.
	page, err := db.MigrationComparisons(ctx, scope, wave.ID, "", 2)
	if err != nil || len(page.Comparisons) != 2 || page.Comparisons[0].ReportSHA256 != final.ReportSHA256 || page.Comparisons[1].ReportSHA256 != unclean.ReportSHA256 ||
		page.Next != page.Comparisons[1].ID {
		t.Fatalf("first page %+v %v", page, err)
	}
	if page, err = db.MigrationComparisons(ctx, scope, wave.ID, page.Next, 2); err != nil || len(page.Comparisons) != 2 || page.Comparisons[0].ReportSHA256 != clean.ReportSHA256 ||
		page.Comparisons[1].ID != recorded.ID || page.Next != "" {
		t.Fatalf("second page %+v %v", page, err)
	}
	for _, after := range []string{secure.NewID(), "nope"} {
		if _, err = db.MigrationComparisons(ctx, scope, wave.ID, after, 2); !errors.Is(err, ErrMigrationComparisonInput) {
			t.Fatal("after", after, err)
		}
	}
	if _, err = db.MigrationComparisons(ctx, scope, secure.NewID(), "", 2); !errors.Is(err, ErrNotFound) {
		t.Fatal("unknown wave listing", err)
	}
	detail, err := db.MigrationComparisonDifferences(ctx, scope, wave.ID, recorded.ID, 0, 2)
	if err != nil || detail.Comparison.ID != recorded.ID || len(detail.Differences) != 2 || detail.Next != 2 ||
		detail.Differences[0] != (MigrationDifference{Ordinal: 1, Path: "new\nline.csv", Status: "new_at_source"}) ||
		detail.Differences[1] != (MigrationDifference{Ordinal: 2, Path: "reports/a.csv", Status: "source_changed", Source: strings.Repeat("b", 64), Copied: strings.Repeat("c", 64)}) {
		t.Fatalf("first differences %+v %v", detail, err)
	}
	if detail, err = db.MigrationComparisonDifferences(ctx, scope, wave.ID, recorded.ID, detail.Next, 2); err != nil || len(detail.Differences) != 1 ||
		detail.Differences[0].Path != "reports/refused.bin" || detail.Next != 0 {
		t.Fatalf("last differences %+v %v", detail, err)
	}
	if _, err = db.MigrationComparisonDifferences(ctx, scope, wave.ID, recorded.ID, 4, 2); !errors.Is(err, ErrMigrationComparisonInput) {
		t.Fatal("after beyond the differences", err)
	}
	if _, err = db.MigrationComparisonDifferences(ctx, scope, wave.ID, secure.NewID(), 0, 2); !errors.Is(err, ErrNotFound) {
		t.Fatal("unknown comparison", err)
	}

	// Another account of the same partner neither reads nor files them.
	if _, err = db.MigrationComparisons(ctx, other, wave.ID, "", 10); !errors.Is(err, ErrNotFound) {
		t.Fatal("another account listed them", err)
	}
	if _, err = db.MigrationComparisonDifferences(ctx, other, wave.ID, recorded.ID, 0, 10); !errors.Is(err, ErrNotFound) {
		t.Fatal("another account read the differences", err)
	}
	foreign := first
	foreign.ReportSHA256 = strings.Repeat("8", 64)
	if _, _, err = db.RecordMigrationComparison(ctx, other, manifest, foreign, differences); !errors.Is(err, ErrNotFound) {
		t.Fatal("another account filed a comparison", err)
	}

	// With the application bypassed, PostgreSQL still keeps every record
	// as filed: no edits, no removals, nothing added, nothing without its
	// event, and no comparison whose differences do not match its counts.
	admin, err := connect(ctx, adminPath)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	for _, sql := range []string{
		`UPDATE migration_comparisons SET identical=identical+1 WHERE comparison_id=$1`,
		`DELETE FROM migration_comparisons WHERE comparison_id=$1`,
		`UPDATE migration_comparison_differences SET status='target_changed' WHERE comparison_id=$1`,
		`DELETE FROM migration_comparison_differences WHERE comparison_id=$1`,
		`INSERT INTO migration_comparison_differences(tenant_id,partner_id,actor_id,comparison_id,ordinal,path,status)
			SELECT tenant_id,partner_id,actor_id,comparison_id,4,'slipped-in.csv','new_at_source' FROM migration_comparisons WHERE comparison_id=$1`,
		`INSERT INTO migration_comparisons(tenant_id,partner_id,actor_id,wave_id,comparison_id,purpose,report_sha256,identical,source_changed,target_changed,
			new_at_source,gone_from_source,not_copied,checked_at,recorded_event_id)
			SELECT tenant_id,partner_id,actor_id,wave_id,gen_random_uuid(),'cut_over',repeat('6',64),5,0,0,0,0,0,now(),recorded_event_id FROM migration_comparisons WHERE comparison_id=$1`,
	} {
		if _, err = admin.Exec(ctx, sql, recorded.ID); err == nil {
			t.Fatal("PostgreSQL accepted", strings.Fields(sql)[0], strings.Fields(sql)[2])
		}
	}
	tx, err := db.Begin(ctx, scope)
	if err != nil {
		t.Fatal(err)
	}
	short := MigrationComparison{ID: MigrationComparisonID(wave.ID, strings.Repeat("5", 64)), Wave: wave.ID, Purpose: "check", ReportSHA256: strings.Repeat("5", 64), Identical: 4, NewAtSource: 1}
	event, err := tx.Append(ctx, "MigrationWaveCompared", wave.ID, migrationComparisonRecorded{short.ID, wave.ID, "check", short.ReportSHA256, 4, 0, 0, 1, 0, 0})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Tx.Exec(ctx, `INSERT INTO migration_comparisons(tenant_id,partner_id,actor_id,wave_id,comparison_id,purpose,report_sha256,identical,source_changed,
		target_changed,new_at_source,gone_from_source,not_copied,checked_at,recorded_event_id) VALUES($1,$2,$3,$4,$5,'check',$6,4,0,0,1,0,0,now(),$7)`,
		scope.Tenant, scope.Partner, tx.Actor, wave.ID, short.ID, short.ReportSHA256, event); err != nil {
		t.Fatal(err)
	}
	if err = tx.Tx.Commit(ctx); err == nil || !strings.Contains(err.Error(), "exactly the differences it counts") {
		t.Fatal("a comparison without its counted difference committed", err)
	}
	page, err = db.MigrationComparisons(ctx, scope, wave.ID, "", 100)
	if err != nil || len(page.Comparisons) != 4 {
		t.Fatalf("records after the bypass attempts %+v %v", page, err)
	}
	if detail, err = db.MigrationComparisonDifferences(ctx, scope, wave.ID, recorded.ID, 0, 100); err != nil || len(detail.Differences) != 3 {
		t.Fatalf("differences after the bypass attempts %+v %v", detail, err)
	}
	t.Logf("comparisons filed once with every difference, replayed, read newest first and in report order, private to their account, kept as filed when the application is bypassed; cut-over only on a recorded identical cut-over comparison")
}

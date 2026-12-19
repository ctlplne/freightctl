package store

import (
	"context"
	"errors"
	"strings"
	"time"
	"unicode/utf8"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/jackc/pgx/v5"
)

// MigrationComparison is one recorded walk-through of a wave (migration
// 170): when it ran, why (a check, or the last look a cut-over took), the
// SHA-256 of its report and how many files matched or differed in each way.
// Like a moving-house checklist filed with the move, it lets anyone see what
// was compared without the operator's own copy of the report.
type MigrationComparison struct {
	ID             string    `json:"comparison_id"`
	Wave           string    `json:"wave_id"`
	Purpose        string    `json:"purpose"`
	ReportSHA256   string    `json:"report_sha256"`
	Identical      int       `json:"identical"`
	SourceChanged  int       `json:"source_changed"`
	TargetChanged  int       `json:"target_changed"`
	NewAtSource    int       `json:"new_at_source"`
	GoneFromSource int       `json:"gone_from_source"`
	NotCopied      int       `json:"not_copied"`
	CheckedAt      time.Time `json:"checked_at"`
	RecordedAt     time.Time `json:"recorded_at"`
}

// Differences is how many files the comparison found different.
func (c MigrationComparison) Differences() int {
	return c.SourceChanged + c.TargetChanged + c.NewAtSource + c.GoneFromSource + c.NotCopied
}

// MigrationDifference is one file a comparison found different, numbered
// in the report's path order. Path is relative to the incumbent's root.
type MigrationDifference struct {
	Ordinal int    `json:"ordinal"`
	Path    string `json:"path"`
	Status  string `json:"status"`
	Source  string `json:"source_sha256,omitempty"`
	Copied  string `json:"copied_sha256,omitempty"`
}

// MigrationComparisonPage is one page of a wave's comparisons, newest
// first.
type MigrationComparisonPage struct {
	Comparisons []MigrationComparison `json:"comparisons"`
	Next        string                `json:"next,omitempty"`
}

// MigrationComparisonDetail is one comparison and one page of the files it
// found different; Next is the ordinal to pass as after for the next page.
type MigrationComparisonDetail struct {
	Comparison  MigrationComparison   `json:"comparison"`
	Differences []MigrationDifference `json:"differences"`
	Next        int                   `json:"next,omitempty"`
}

var ErrMigrationComparisonInput = errors.New("invalid migration comparison")

// A comparison walks at most a wave's 100,000 listed entries and 100,000
// more found at the source (internal/migration Compare).
const maxMigrationDifferences = 200000

// MigrationComparisonID is the comparison a report makes for a wave: the
// same report recorded again is the same comparison.
func MigrationComparisonID(wave, reportSHA256 string) string {
	h := secure.Digest([]byte("freightctl-derived-migration-comparison\x00" + strings.ToLower(wave) + "\x00" + reportSHA256))
	b := []byte(h[:32])
	b[12] = '8'                                                    // version 8: application-defined
	b[16] = "89ab"[strings.IndexByte("0123456789abcdef", b[16])%4] // RFC 9562 variant
	s := string(b)
	return s[:8] + "-" + s[8:12] + "-" + s[12:16] + "-" + s[16:20] + "-" + s[20:]
}

const migrationComparisonColumns = `comparison_id::text,wave_id::text,purpose,report_sha256,identical,source_changed,target_changed,new_at_source,
	gone_from_source,not_copied,checked_at,recorded_at`

func scanMigrationComparison(row pgx.Row) (*MigrationComparison, error) {
	c := &MigrationComparison{}
	err := row.Scan(&c.ID, &c.Wave, &c.Purpose, &c.ReportSHA256, &c.Identical, &c.SourceChanged, &c.TargetChanged, &c.NewAtSource,
		&c.GoneFromSource, &c.NotCopied, &c.CheckedAt, &c.RecordedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	// Answers give instants in UTC, whatever zone the server runs in.
	c.CheckedAt, c.RecordedAt = c.CheckedAt.UTC(), c.RecordedAt.UTC()
	return c, err
}

type migrationComparisonRecorded struct {
	ID             string `json:"comparison_id"`
	Wave           string `json:"wave_id"`
	Purpose        string `json:"purpose"`
	ReportSHA256   string `json:"report_sha256"`
	Identical      int    `json:"identical"`
	SourceChanged  int    `json:"source_changed"`
	TargetChanged  int    `json:"target_changed"`
	NewAtSource    int    `json:"new_at_source"`
	GoneFromSource int    `json:"gone_from_source"`
	NotCopied      int    `json:"not_copied"`
}

func validMigrationDifferences(c MigrationComparison, differences []MigrationDifference) bool {
	counts := map[string]int{}
	for _, d := range differences {
		copied := d.Status == "source_changed" || d.Status == "target_changed" || d.Status == "gone_from_source"
		switch {
		case d.Path == "" || len(d.Path) > 65535 || !utf8.ValidString(d.Path) || strings.ContainsRune(d.Path, 0):
			return false
		case d.Status != "source_changed" && d.Status != "target_changed" && d.Status != "new_at_source" && d.Status != "gone_from_source" && d.Status != "not_copied":
			return false
		case (d.Status == "source_changed") != (d.Source != "") || (d.Source != "" && !validHex64(d.Source)):
			return false
		case copied != (d.Copied != "") || (d.Copied != "" && !validHex64(d.Copied)):
			return false
		}
		counts[d.Status]++
	}
	return counts["source_changed"] == c.SourceChanged && counts["target_changed"] == c.TargetChanged && counts["new_at_source"] == c.NewAtSource &&
		counts["gone_from_source"] == c.GoneFromSource && counts["not_copied"] == c.NotCopied
}

// RecordMigrationComparison files one comparison of the caller's own wave,
// with every difference it found, in one transaction with its event. The
// wave must have been copied from the manifest whose SHA-256 is given. The
// comparison's ID comes from the wave and the report, so recording the same
// report again returns the first record (replayed); the same report with
// other counts or another purpose is a conflict.
func (s *Store) RecordMigrationComparison(ctx context.Context, scope Scope, manifestSHA256 string, c MigrationComparison, differences []MigrationDifference) (*MigrationComparison, bool, error) {
	if !ValidID(c.Wave) || !validHex64(manifestSHA256) || !validHex64(c.ReportSHA256) || (c.Purpose != "check" && c.Purpose != "cut_over") ||
		c.Identical < 0 || c.SourceChanged < 0 || c.TargetChanged < 0 || c.NewAtSource < 0 || c.GoneFromSource < 0 || c.NotCopied < 0 ||
		c.Identical > maxMigrationDifferences || c.Differences() > maxMigrationDifferences || c.CheckedAt.IsZero() || !validMigrationDifferences(c, differences) {
		return nil, false, ErrMigrationComparisonInput
	}
	c.ID = MigrationComparisonID(c.Wave, c.ReportSHA256)
	t, err := s.Begin(ctx, scope)
	if err != nil {
		return nil, false, err
	}
	defer t.Tx.Rollback(ctx)
	if err = t.Reauthorize(ctx); err != nil {
		return nil, false, err
	}
	if err = t.Require("write"); err != nil {
		return nil, false, err
	}
	if _, err = t.Tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('migration-comparison:'||$1,0))`, c.ID); err != nil {
		return nil, false, err
	}
	var manifest string
	if err = t.Tx.QueryRow(ctx, `SELECT manifest_sha256 FROM migration_waves WHERE wave_id=$1`, c.Wave).Scan(&manifest); errors.Is(err, pgx.ErrNoRows) {
		return nil, false, ErrNotFound
	} else if err != nil {
		return nil, false, err
	}
	if manifest != manifestSHA256 {
		return nil, false, ErrConflict
	}
	if prior, err := scanMigrationComparison(t.Tx.QueryRow(ctx, `SELECT `+migrationComparisonColumns+` FROM migration_comparisons WHERE comparison_id=$1`, c.ID)); err == nil {
		if prior.Purpose != c.Purpose || prior.Identical != c.Identical || prior.SourceChanged != c.SourceChanged || prior.TargetChanged != c.TargetChanged ||
			prior.NewAtSource != c.NewAtSource || prior.GoneFromSource != c.GoneFromSource || prior.NotCopied != c.NotCopied {
			return nil, false, ErrConflict
		}
		return prior, true, t.Tx.Commit(ctx)
	} else if !errors.Is(err, ErrNotFound) {
		return nil, false, err
	}
	event, err := t.Append(ctx, "MigrationWaveCompared", c.Wave, migrationComparisonRecorded{c.ID, c.Wave, c.Purpose, c.ReportSHA256, c.Identical,
		c.SourceChanged, c.TargetChanged, c.NewAtSource, c.GoneFromSource, c.NotCopied})
	if err != nil {
		return nil, false, err
	}
	recorded, err := scanMigrationComparison(t.Tx.QueryRow(ctx, `INSERT INTO migration_comparisons(tenant_id,partner_id,actor_id,wave_id,comparison_id,purpose,report_sha256,
		identical,source_changed,target_changed,new_at_source,gone_from_source,not_copied,checked_at,recorded_event_id)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15) RETURNING `+migrationComparisonColumns,
		t.Scope.Tenant, t.Scope.Partner, t.Actor, c.Wave, c.ID, c.Purpose, c.ReportSHA256, c.Identical, c.SourceChanged, c.TargetChanged, c.NewAtSource,
		c.GoneFromSource, c.NotCopied, c.CheckedAt.UTC(), event))
	if err != nil {
		return nil, false, constraintError(err)
	}
	// Row-level security rules out COPY, so the differences go in as
	// INSERT … SELECT over arrays, in chunks bounded by rows and path bytes.
	for start := 0; start < len(differences); {
		end, size := start, 0
		for end < len(differences) && end-start < 1000 && size < 4<<20 {
			size += len(differences[end].Path)
			end++
		}
		ordinals, paths, statuses, sources, copies := make([]int32, 0, end-start), make([]string, 0, end-start), make([]string, 0, end-start), make([]string, 0, end-start), make([]string, 0, end-start)
		for i := start; i < end; i++ {
			d := differences[i]
			ordinals, paths, statuses, sources, copies = append(ordinals, int32(i+1)), append(paths, d.Path), append(statuses, d.Status), append(sources, d.Source), append(copies, d.Copied)
		}
		if _, err = t.Tx.Exec(ctx, `INSERT INTO migration_comparison_differences(tenant_id,partner_id,actor_id,comparison_id,ordinal,path,status,source_sha256,copied_sha256)
			SELECT $1,$2,$3,$4,o,p,s,nullif(src,''),nullif(cp,'') FROM unnest($5::int[],$6::text[],$7::text[],$8::text[],$9::text[]) AS u(o,p,s,src,cp)`,
			t.Scope.Tenant, t.Scope.Partner, t.Actor, c.ID, ordinals, paths, statuses, sources, copies); err != nil {
			return nil, false, constraintError(err)
		}
		start = end
	}
	if err = t.Tx.Commit(ctx); err != nil {
		return nil, false, constraintError(err)
	}
	return recorded, false, nil
}

// MigrationComparisons lists the comparisons recorded for the caller's own
// wave, newest first. after names the last comparison of the previous page;
// it must be one of this wave's.
func (s *Store) MigrationComparisons(ctx context.Context, scope Scope, wave, after string, limit int) (*MigrationComparisonPage, error) {
	if !ValidID(wave) {
		return nil, ErrNotFound
	}
	if (after != "" && !ValidID(after)) || limit < 1 || limit > 100 {
		return nil, ErrMigrationComparisonInput
	}
	t, err := s.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	var known, afterKnown bool
	if err = t.Tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM migration_waves WHERE wave_id=$1),
		$2='' OR EXISTS(SELECT 1 FROM migration_comparisons WHERE wave_id=$1 AND comparison_id=nullif($2,'')::uuid)`, wave, after).Scan(&known, &afterKnown); err != nil {
		return nil, err
	}
	if !known {
		return nil, ErrNotFound
	}
	if !afterKnown {
		return nil, ErrMigrationComparisonInput
	}
	rows, err := t.Tx.Query(ctx, `SELECT `+migrationComparisonColumns+` FROM migration_comparisons WHERE wave_id=$1
		AND ($2='' OR (recorded_at,comparison_id)<(SELECT a.recorded_at,a.comparison_id FROM migration_comparisons a WHERE a.comparison_id=nullif($2,'')::uuid))
		ORDER BY recorded_at DESC,comparison_id DESC LIMIT $3`, wave, after, limit+1)
	if err != nil {
		return nil, err
	}
	page := &MigrationComparisonPage{Comparisons: []MigrationComparison{}}
	for rows.Next() {
		c, err := scanMigrationComparison(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		page.Comparisons = append(page.Comparisons, *c)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return nil, err
	}
	if len(page.Comparisons) > limit {
		page.Next = page.Comparisons[limit-1].ID
		page.Comparisons = page.Comparisons[:limit]
	}
	if err = t.Reauthorize(ctx); err != nil {
		return nil, err
	}
	return page, t.Tx.Commit(ctx)
}

// MigrationComparisonDifferences reads one comparison of the caller's own
// wave and the files it found different, in report order after the given
// ordinal (0 for the first page).
func (s *Store) MigrationComparisonDifferences(ctx context.Context, scope Scope, wave, comparison string, after, limit int) (*MigrationComparisonDetail, error) {
	if !ValidID(wave) || !ValidID(comparison) {
		return nil, ErrNotFound
	}
	if after < 0 || limit < 1 || limit > 500 {
		return nil, ErrMigrationComparisonInput
	}
	t, err := s.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	c, err := scanMigrationComparison(t.Tx.QueryRow(ctx, `SELECT `+migrationComparisonColumns+` FROM migration_comparisons WHERE wave_id=$1 AND comparison_id=$2`, wave, comparison))
	if err != nil {
		return nil, err
	}
	if after > c.Differences() {
		return nil, ErrMigrationComparisonInput
	}
	rows, err := t.Tx.Query(ctx, `SELECT ordinal,path,status,coalesce(source_sha256,''),coalesce(copied_sha256,'') FROM migration_comparison_differences
		WHERE comparison_id=$1 AND ordinal>$2 ORDER BY ordinal LIMIT $3`, comparison, after, limit+1)
	if err != nil {
		return nil, err
	}
	detail := &MigrationComparisonDetail{Comparison: *c, Differences: []MigrationDifference{}}
	for rows.Next() {
		var d MigrationDifference
		if err = rows.Scan(&d.Ordinal, &d.Path, &d.Status, &d.Source, &d.Copied); err != nil {
			rows.Close()
			return nil, err
		}
		detail.Differences = append(detail.Differences, d)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return nil, err
	}
	if len(detail.Differences) > limit {
		detail.Next = detail.Differences[limit-1].Ordinal
		detail.Differences = detail.Differences[:limit]
	}
	if err = t.Reauthorize(ctx); err != nil {
		return nil, err
	}
	return detail, t.Tx.Commit(ctx)
}

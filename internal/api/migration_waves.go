package api

import (
	"errors"
	"net/http"
	"strconv"

	"github.com/ctlplne/freightctl/internal/store"
)

// Migration waves (store/migration_waves.go): an account reads its own waves,
// newest first, and one wave by ID, and the comparisons recorded for a wave
// (store/migration_comparisons.go), newest first, and one comparison with
// the files it found different, a page at a time. Copying, comparing,
// cutting over and rolling back stay CLI actions (migration-copy-sftp,
// migration-compare-sftp, migration-cutover-sftp, migration-rollback-sftp),
// because each signs in to the incumbent server with credentials on the
// operator's host; the comparisons they record are read here.
var migrationWaveRoutes = []string{
	"GET /v1/tenants/{tenant}/partners/{partner}/migration-waves",
	"GET /v1/tenants/{tenant}/partners/{partner}/migration-waves/{wave}",
	"GET /v1/tenants/{tenant}/partners/{partner}/migration-waves/{wave}/comparisons",
	"GET /v1/tenants/{tenant}/partners/{partner}/migration-waves/{wave}/comparisons/{comparison}",
}

func (s *Server) migrationWaves(w http.ResponseWriter, r *http.Request) {
	scope, err := scope(r)
	if err != nil {
		failure(w, err)
		return
	}
	query := r.URL.Query()
	// limit and after are numbers or IDs; a malformed one is the listing's
	// own refusal.
	number := func(name string, fallback int, refusal error) int {
		value := query.Get(name)
		if value == "" || err != nil {
			return fallback
		}
		n, convErr := strconv.Atoi(value)
		if convErr != nil {
			err = refusal
		}
		return n
	}
	var result any
	switch r.Pattern {
	case migrationWaveRoutes[0]:
		limit := number("limit", 25, store.ErrMigrationWaveInput)
		if err == nil {
			result, err = s.Service.DB.MigrationWaves(r.Context(), scope, query.Get("after"), limit)
		}
	case migrationWaveRoutes[1]:
		result, err = s.Service.DB.MigrationWaveStatus(r.Context(), scope, r.PathValue("wave"))
	case migrationWaveRoutes[2]:
		limit := number("limit", 25, store.ErrMigrationComparisonInput)
		if err == nil {
			result, err = s.Service.DB.MigrationComparisons(r.Context(), scope, r.PathValue("wave"), query.Get("after"), limit)
		}
	default:
		after, limit := number("after", 0, store.ErrMigrationComparisonInput), number("limit", 100, store.ErrMigrationComparisonInput)
		if err == nil {
			result, err = s.Service.DB.MigrationComparisonDifferences(r.Context(), scope, r.PathValue("wave"), r.PathValue("comparison"), after, limit)
		}
	}
	if err != nil {
		failure(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	respond(w, 200, result)
}

// migrationWaveStatus names a wave or comparison listing's own refusal.
func migrationWaveStatus(err error) (int, string, bool) {
	if errors.Is(err, store.ErrMigrationWaveInput) {
		return 400, "invalid_migration_wave", true
	}
	if errors.Is(err, store.ErrMigrationComparisonInput) {
		return 400, "invalid_migration_comparison", true
	}
	return 0, "", false
}

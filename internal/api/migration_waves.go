package api

import (
	"errors"
	"net/http"
	"strconv"

	"github.com/ctlplne/freightctl/internal/store"
)

// Migration waves (store/migration_waves.go): an account reads its own waves,
// newest first, and one wave by ID. Copying, cutting over and rolling back
// stay CLI actions (migration-copy-sftp, migration-cutover-sftp,
// migration-rollback-sftp), because each signs in to the incumbent server
// with credentials on the operator's host.
var migrationWaveRoutes = []string{
	"GET /v1/tenants/{tenant}/partners/{partner}/migration-waves",
	"GET /v1/tenants/{tenant}/partners/{partner}/migration-waves/{wave}",
}

func (s *Server) migrationWaves(w http.ResponseWriter, r *http.Request) {
	scope, err := scope(r)
	if err != nil {
		failure(w, err)
		return
	}
	var result any
	if r.Pattern == migrationWaveRoutes[0] {
		limit := 25
		if value := r.URL.Query().Get("limit"); value != "" {
			if limit, err = strconv.Atoi(value); err != nil {
				err = store.ErrMigrationWaveInput
			}
		}
		if err == nil {
			result, err = s.Service.DB.MigrationWaves(r.Context(), scope, r.URL.Query().Get("after"), limit)
		}
	} else {
		result, err = s.Service.DB.MigrationWaveStatus(r.Context(), scope, r.PathValue("wave"))
	}
	if err != nil {
		failure(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	respond(w, 200, result)
}

// migrationWaveStatus names a wave listing's own refusal.
func migrationWaveStatus(err error) (int, string, bool) {
	if errors.Is(err, store.ErrMigrationWaveInput) {
		return 400, "invalid_migration_wave", true
	}
	return 0, "", false
}

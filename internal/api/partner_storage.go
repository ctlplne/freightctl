package api

import (
	"net/http"
	"strconv"

	"github.com/ctlplne/freightctl/internal/store"
)

// partnerStorage tells a tenant administrator what the tenant and its
// partners store and may store (custody/storage_limits.go), and limits one
// partner, or with a rule every partner without a limit of its own.
func (s *Server) partnerStorage(w http.ResponseWriter, r *http.Request) {
	scope, err := scope(r)
	if err != nil {
		failure(w, err)
		return
	}
	var result any
	if r.Method == http.MethodPut {
		var request store.PartnerStorageCommand
		key, _, valid := tusHeader(r, "Idempotency-Key")
		if !valid || boundedControlInput(w, r, 2<<10, &request) != nil {
			err = store.ErrPartnerStorageInput
		} else if target := r.PathValue("target"); target == "" {
			result, err = s.Service.SetPartnerStorageRule(r.Context(), scope, key, request)
		} else {
			result, err = s.Service.SetPartnerStorage(r.Context(), scope, key, target, request)
		}
	} else {
		limit := 50
		if v := r.URL.Query().Get("limit"); v != "" {
			if limit, err = strconv.Atoi(v); err != nil {
				limit = 0 // which the store refuses
			}
		}
		result, err = s.Service.PartnerStorage(r.Context(), scope, r.URL.Query().Get("after"), limit)
	}
	if err != nil {
		failure(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	respond(w, 200, result)
}

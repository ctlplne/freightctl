package api

import (
	"github.com/ctlplne/freightctl/internal/store"
	"net/http"
	"strconv"
)

// accountRoutes is the one list the mux registers and the contract test
// compares against docs/api/accounts.openapi.json: list or search the
// partner's accounts, read one, and create, rotate, renew, update or
// revoke one by command. Account managers only.
var accountRoutes = []string{
	"GET /v1/tenants/{tenant}/partners/{partner}/accounts",
	"GET /v1/tenants/{tenant}/partners/{partner}/accounts/{account}",
	"POST /v1/tenants/{tenant}/partners/{partner}/accounts/commands",
}

func (s *Server) accounts(w http.ResponseWriter, r *http.Request) {
	scope, err := scope(r)
	if err != nil {
		failure(w, err)
		return
	}
	var result any
	switch r.Pattern {
	case accountRoutes[2]:
		var command store.AccountCommand
		if workflowInput(w, r, &command) != nil {
			err = store.ErrAccountInput
		} else {
			result, err = s.Service.DB.ChangeAccount(r.Context(), scope, r.Header.Get("Idempotency-Key"), command)
		}
	case accountRoutes[1]:
		result, err = s.Service.DB.Account(r.Context(), scope, r.PathValue("account"))
	default:
		limit := 50
		if value := r.URL.Query().Get("limit"); value != "" {
			limit, err = strconv.Atoi(value)
		}
		if err != nil {
			err = store.ErrAccountInput
		} else {
			result, err = s.Service.DB.SearchAccounts(r.Context(), scope, r.URL.Query().Get("after"), limit, r.URL.Query().Get("q"))
		}
	}
	if err != nil {
		failure(w, err)
		return
	}
	respond(w, 200, result)
}

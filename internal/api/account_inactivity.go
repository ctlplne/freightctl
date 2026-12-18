package api

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"

	"github.com/ctlplne/freightctl/internal/store"
	"github.com/ctlplne/freightctl/internal/workflow"
)

// Account inactivity (store/account_inactivity.go): a partner's rule that
// stops accounts nobody has used for a number of days, and the account
// manager's reactivation of one stopped account.
var accountInactivityRoutes = []string{
	"GET /v1/tenants/{tenant}/partners/{partner}/account-inactivity",
	"PUT /v1/tenants/{tenant}/partners/{partner}/account-inactivity",
	"POST /v1/tenants/{tenant}/partners/{partner}/accounts/{account}/reactivate",
}

// accountInactivityView is the rule, and with ?preview_days=N how many
// accounts a rule of N days would stop at once if saved now.
type accountInactivityView struct {
	Rule    *store.AccountInactivity        `json:"rule"`
	Preview *store.AccountInactivityPreview `json:"preview,omitempty"`
}

// accountReactivationRequest is empty: the path names the account.
type accountReactivationRequest struct{}

func (s *Server) accountInactivity(w http.ResponseWriter, r *http.Request) {
	scope, err := scope(r)
	if err != nil {
		failure(w, err)
		return
	}
	var result any
	switch r.Pattern {
	case accountInactivityRoutes[0]:
		preview := 0
		if v := r.URL.Query().Get("preview_days"); v != "" {
			if preview, err = strconv.Atoi(v); err != nil || preview == 0 {
				err = store.ErrInactivityInput
			}
		}
		if err == nil {
			view := accountInactivityView{}
			if view.Rule, view.Preview, err = s.Service.DB.AccountInactivity(r.Context(), scope, preview); err == nil {
				result = view
			}
		}
	case accountInactivityRoutes[1]:
		// Both fields must be present: a client that forgot inactive_days
		// must not turn the rule off by default (null turns it off).
		var in store.AccountInactivityCommand
		var keys map[string]json.RawMessage
		r.Body = http.MaxBytesReader(w, r.Body, 1<<10)
		if data, rerr := io.ReadAll(r.Body); rerr != nil || workflow.Decode(data, &in) != nil || json.Unmarshal(data, &keys) != nil || keys["inactive_days"] == nil || keys["expected_revision"] == nil {
			err = store.ErrInactivityInput
		} else {
			result, err = s.Service.DB.SetAccountInactivity(r.Context(), scope, in)
		}
	default:
		var in accountReactivationRequest
		if boundedControlInput(w, r, 1<<10, &in) != nil {
			err = store.ErrAccountInput
		} else {
			result, err = s.Service.DB.ReactivateAccount(r.Context(), scope, r.PathValue("account"))
		}
	}
	if err != nil {
		failure(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	respond(w, 200, result)
}

// inactivityStatus names the inactivity rule's own refusal; the rest are
// the shared ones (revision_conflict, permission_denied, not_found,
// operation_state_conflict).
func inactivityStatus(err error) (int, string, bool) {
	if errors.Is(err, store.ErrInactivityInput) {
		return 400, "invalid_account_inactivity", true
	}
	return 0, "", false
}

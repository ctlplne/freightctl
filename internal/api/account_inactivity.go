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
// stops accounts nobody has used for a number of days, an account group's
// own stricter rule (store/account_group_inactivity.go), and the account
// manager's reactivation of one stopped account.
var accountInactivityRoutes = []string{
	"GET /v1/tenants/{tenant}/partners/{partner}/account-inactivity",
	"PUT /v1/tenants/{tenant}/partners/{partner}/account-inactivity",
	"POST /v1/tenants/{tenant}/partners/{partner}/accounts/{account}/reactivate",
	"GET /v1/tenants/{tenant}/partners/{partner}/account-groups/{group}/inactivity",
	"PUT /v1/tenants/{tenant}/partners/{partner}/account-groups/{group}/inactivity",
}

// accountInactivityView is the rule, and with ?preview_days=N how many
// accounts a rule of N days would stop at once if saved now.
type accountInactivityView struct {
	Rule    *store.AccountInactivity        `json:"rule"`
	Preview *store.AccountInactivityPreview `json:"preview,omitempty"`
}

// accountGroupInactivityView is one group's rule, and with ?preview_days=N
// how many of its members a rule of N days would stop at once.
type accountGroupInactivityView struct {
	Rule    *store.AccountGroupInactivity   `json:"rule"`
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
	preview := func() int {
		days := 0
		if v := r.URL.Query().Get("preview_days"); v != "" {
			if days, err = strconv.Atoi(v); err != nil || days == 0 {
				err = store.ErrInactivityInput
			}
		}
		return days
	}
	// Both fields must be present: a client that forgot inactive_days must
	// not turn a rule off by default (null turns it off).
	command := func() (in store.AccountInactivityCommand) {
		var keys map[string]json.RawMessage
		r.Body = http.MaxBytesReader(w, r.Body, 1<<10)
		if data, rerr := io.ReadAll(r.Body); rerr != nil || workflow.Decode(data, &in) != nil || json.Unmarshal(data, &keys) != nil || keys["inactive_days"] == nil || keys["expected_revision"] == nil {
			err = store.ErrInactivityInput
		}
		return in
	}
	switch r.Pattern {
	case accountInactivityRoutes[0]:
		if days := preview(); err == nil {
			view := accountInactivityView{}
			if view.Rule, view.Preview, err = s.Service.DB.AccountInactivity(r.Context(), scope, days); err == nil {
				result = view
			}
		}
	case accountInactivityRoutes[1]:
		if in := command(); err == nil {
			result, err = s.Service.DB.SetAccountInactivity(r.Context(), scope, in)
		}
	case accountInactivityRoutes[3]:
		if days := preview(); err == nil {
			view := accountGroupInactivityView{}
			if view.Rule, view.Preview, err = s.Service.DB.AccountGroupInactivity(r.Context(), scope, r.PathValue("group"), days); err == nil {
				result = view
			}
		}
	case accountInactivityRoutes[4]:
		if in := command(); err == nil {
			result, err = s.Service.DB.SetAccountGroupInactivity(r.Context(), scope, r.PathValue("group"), in)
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

package api

import (
	"errors"
	"net/http"
	"strconv"

	"github.com/ctlplne/freightctl/internal/store"
)

// Account notice addresses (store/account_notices.go): where an account's
// stop notice goes. An account manager reads and sets any account's, an
// account its own; each change names the revision it replaces. Notice
// settings (store/account_stop_notices.go) turn the mailed notices on or
// off for the partner, as an account manager; the relay is named by file
// reference and pin, as for attention digests. Account managers also read
// what became of each mailed notice, newest first, a page at a time.
var accountNoticeRoutes = []string{
	"GET /v1/tenants/{tenant}/partners/{partner}/accounts/{account}/notice-address",
	"POST /v1/tenants/{tenant}/partners/{partner}/accounts/{account}/notice-address",
	"GET /v1/tenants/{tenant}/partners/{partner}/account-notice-settings",
	"POST /v1/tenants/{tenant}/partners/{partner}/account-notice-settings",
	"GET /v1/tenants/{tenant}/partners/{partner}/account-stop-notices",
}

// accountNoticeRequest sets (or, with an empty address, clears) the
// address; the path names the account.
type accountNoticeRequest struct {
	Address          string `json:"address"`
	ExpectedRevision int64  `json:"expected_revision"`
}

func (s *Server) accountNotices(w http.ResponseWriter, r *http.Request) {
	scope, err := scope(r)
	if err != nil {
		failure(w, err)
		return
	}
	var result any
	account := r.PathValue("account")
	switch r.Pattern {
	case accountNoticeRoutes[0]:
		result, err = s.Service.DB.AccountNoticeAddress(r.Context(), scope, account)
	case accountNoticeRoutes[1]:
		var in accountNoticeRequest
		if boundedControlInput(w, r, 1<<10, &in) != nil {
			err = store.ErrNoticeInput
		} else {
			result, err = s.Service.DB.SetAccountNoticeAddress(r.Context(), scope, store.AccountNoticeCommand{AccountID: account, Address: in.Address, ExpectedRevision: in.ExpectedRevision})
		}
	case accountNoticeRoutes[2]:
		result, err = s.Service.DB.AccountNoticeSettingsStatus(r.Context(), scope)
	case accountNoticeRoutes[4]:
		limit := 25
		if value := r.URL.Query().Get("limit"); value != "" {
			if limit, err = strconv.Atoi(value); err != nil {
				err = store.ErrNoticeInput
			}
		}
		if err == nil {
			result, err = s.Service.DB.AccountStopNotices(r.Context(), scope, r.URL.Query().Get("after"), limit)
		}
	default:
		var in store.AccountNoticeSettingsCommand
		if boundedControlInput(w, r, 16<<10, &in) != nil {
			err = store.ErrNoticeInput
		} else {
			result, err = s.Service.DB.SetAccountNoticeSettings(r.Context(), scope, in)
		}
	}
	if err != nil {
		failure(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	respond(w, 200, result)
}

// noticeStatus names a notice address's own refusal.
func noticeStatus(err error) (int, string, bool) {
	if errors.Is(err, store.ErrNoticeInput) {
		return 400, "invalid_account_notice", true
	}
	return 0, "", false
}

package api

import (
	"errors"
	"net/http"

	"github.com/ctlplne/freightctl/internal/store"
)

// Account notice addresses (store/account_notices.go): where an account's
// stop notice goes. An account manager reads and sets any account's, an
// account its own; each change names the revision it replaces.
var accountNoticeRoutes = []string{
	"GET /v1/tenants/{tenant}/partners/{partner}/accounts/{account}/notice-address",
	"POST /v1/tenants/{tenant}/partners/{partner}/accounts/{account}/notice-address",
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
	if r.Pattern == accountNoticeRoutes[0] {
		result, err = s.Service.DB.AccountNoticeAddress(r.Context(), scope, account)
	} else {
		var in accountNoticeRequest
		if boundedControlInput(w, r, 1<<10, &in) != nil {
			err = store.ErrNoticeInput
		} else {
			result, err = s.Service.DB.SetAccountNoticeAddress(r.Context(), scope, store.AccountNoticeCommand{AccountID: account, Address: in.Address, ExpectedRevision: in.ExpectedRevision})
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

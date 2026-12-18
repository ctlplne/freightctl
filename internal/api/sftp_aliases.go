package api

import (
	"errors"
	"net/http"
	"strconv"

	"github.com/ctlplne/freightctl/internal/store"
)

// SFTP login names: a short username an account manager gives an account
// once, so a partner signs in to an SFTP listener started with
// --sftp-login-alias-scope for this partner without the long
// tenant.partner.account login. The account's own key still has to verify.
var sftpAliasRoutes = []string{
	"GET /v1/tenants/{tenant}/partners/{partner}/sftp-login-aliases",
	"POST /v1/tenants/{tenant}/partners/{partner}/sftp-login-aliases",
}

type sftpAliasRequest struct {
	AccountID string `json:"account_id"`
	Alias     string `json:"alias"`
}

func (s *Server) sftpAliases(w http.ResponseWriter, r *http.Request) {
	scope, err := scope(r)
	if err != nil {
		failure(w, err)
		return
	}
	if r.Pattern == sftpAliasRoutes[0] {
		limit := 100
		if v := r.URL.Query().Get("limit"); v != "" {
			if limit, err = strconv.Atoi(v); err != nil {
				fail(w, 400, "invalid_page_limit")
				return
			}
		}
		page, err := s.Service.DB.SFTPLoginAliases(r.Context(), scope, r.URL.Query().Get("after"), limit)
		if err != nil {
			if errors.Is(err, store.ErrAccountInput) {
				fail(w, 400, "invalid_page_limit")
				return
			}
			failure(w, err)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		respond(w, 200, page)
		return
	}
	var in sftpAliasRequest
	if boundedControlInput(w, r, 1<<10, &in) != nil {
		fail(w, 400, "invalid_sftp_login_alias")
		return
	}
	switch err = s.Service.DB.SetSFTPLoginAlias(r.Context(), scope, in.Alias, in.AccountID); {
	case errors.Is(err, store.ErrAccountInput):
		fail(w, 400, "invalid_sftp_login_alias")
	case errors.Is(err, store.ErrConflict):
		fail(w, 409, "sftp_login_alias_taken")
	case err != nil:
		failure(w, err)
	default:
		w.Header().Set("Cache-Control", "no-store")
		respond(w, 200, in)
	}
}

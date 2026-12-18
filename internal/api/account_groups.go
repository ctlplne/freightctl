package api

import (
	"errors"
	"io"
	"net/http"

	"github.com/ctlplne/freightctl/internal/store"
	"github.com/ctlplne/freightctl/internal/workflow"
)

// Account groups: named sets of a partner's accounts that a folder can name
// with setstat's group_id, so its group bits apply only to the members.
var accountGroupRoutes = []string{
	"GET /v1/tenants/{tenant}/partners/{partner}/account-groups",
	"POST /v1/tenants/{tenant}/partners/{partner}/account-groups",
}

type accountGroupList struct {
	Groups []store.AccountGroup `json:"groups"`
	Limit  int                  `json:"limit"`
}

func (s *Server) accountGroups(w http.ResponseWriter, r *http.Request) {
	scope, err := scope(r)
	if err != nil {
		failure(w, err)
		return
	}
	var result any
	if r.Pattern == accountGroupRoutes[0] {
		var list []store.AccountGroup
		if list, err = s.Service.DB.AccountGroups(r.Context(), scope); err == nil {
			result = accountGroupList{Groups: list, Limit: 200}
		}
	} else {
		// Up to 1,000 members is about 40 KB, above the shared 32 KiB control
		// bound, so the body is read under its own 64 KiB bound and decoded
		// by the same strict decoder.
		var in store.AccountGroupCommand
		r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
		if data, rerr := io.ReadAll(r.Body); rerr != nil || workflow.Decode(data, &in) != nil {
			err = store.ErrGroupInput
		} else {
			result, err = s.Service.DB.ChangeAccountGroup(r.Context(), scope, in)
		}
	}
	if err != nil {
		failure(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	respond(w, 200, result)
}

// groupStatus names each account group refusal.
func groupStatus(err error) (int, string, bool) {
	switch {
	case errors.Is(err, store.ErrGroupInput):
		return 400, "invalid_account_group", true
	case errors.Is(err, store.ErrGroupNotFound):
		return 404, "account_group_not_found", true
	case errors.Is(err, store.ErrGroupRetired):
		return 409, "account_group_retired", true
	}
	return 0, "", false
}

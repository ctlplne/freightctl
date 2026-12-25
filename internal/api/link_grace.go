package api

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/ctlplne/freightctl/internal/store"
	"github.com/ctlplne/freightctl/internal/workflow"
)

// Link grace (store/link_grace.go): how many days after a person's latest
// sign-in through an identity provider the links they made keep working.
var linkGraceRoutes = []string{
	"GET /v1/tenants/{tenant}/partners/{partner}/link-grace",
	"PUT /v1/tenants/{tenant}/partners/{partner}/link-grace",
}

func (s *Server) linkGrace(w http.ResponseWriter, r *http.Request) {
	scope, err := scope(r)
	if err != nil {
		failure(w, err)
		return
	}
	var result any
	if r.Pattern == linkGraceRoutes[0] {
		result, err = s.Service.DB.LinkGrace(r.Context(), scope)
	} else {
		// Both fields must be present: a client that forgot grace_days must
		// not turn the rule off by default (null turns it off).
		var in store.LinkGraceCommand
		var keys map[string]json.RawMessage
		data, rerr := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<10))
		if rerr != nil || workflow.Decode(data, &in) != nil || json.Unmarshal(data, &keys) != nil || keys["grace_days"] == nil || keys["expected_revision"] == nil {
			err = store.ErrLinkGraceInput
		} else {
			result, err = s.Service.DB.SetLinkGrace(r.Context(), scope, in)
		}
	}
	if err != nil {
		failure(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	respond(w, 200, result)
}

// linkGraceStatus names the link rule's own refusal; the rest are the shared
// ones (revision_conflict, permission_denied).
func linkGraceStatus(err error) (int, string, bool) {
	if errors.Is(err, store.ErrLinkGraceInput) {
		return 400, "invalid_link_grace", true
	}
	return 0, "", false
}

package api

import (
	"errors"
	"net/http"

	"github.com/ctlplne/freightctl/internal/store"
)

// Account templates: an account manager's approved shapes for new accounts,
// and making an account from one.
var accountTemplateRoutes = []string{
	"GET /v1/tenants/{tenant}/partners/{partner}/account-templates",
	"POST /v1/tenants/{tenant}/partners/{partner}/account-templates",
	"POST /v1/tenants/{tenant}/partners/{partner}/account-templates/{template}/accounts",
}

type accountTemplateList struct {
	Templates []store.AccountTemplate `json:"templates"`
	Limit     int                     `json:"limit"`
}

type templateAccountRequest struct {
	TemplateRevision int64  `json:"template_revision"`
	ID               string `json:"id"`
	Label            string `json:"label"`
	CredentialHash   string `json:"credential_sha256"`
}

func (s *Server) accountTemplates(w http.ResponseWriter, r *http.Request) {
	scope, err := scope(r)
	if err != nil {
		failure(w, err)
		return
	}
	var result any
	status := 200
	switch r.Pattern {
	case accountTemplateRoutes[0]:
		var list []store.AccountTemplate
		if list, err = s.Service.DB.AccountTemplates(r.Context(), scope); err == nil {
			result = accountTemplateList{Templates: list, Limit: 200}
		}
	case accountTemplateRoutes[1]:
		var in store.AccountTemplateCommand
		if boundedControlInput(w, r, 4<<10, &in) != nil {
			err = store.ErrTemplateInput
			break
		}
		result, err = s.Service.DB.ChangeAccountTemplate(r.Context(), scope, in)
	case accountTemplateRoutes[2]:
		var in templateAccountRequest
		if boundedControlInput(w, r, 2<<10, &in) != nil {
			err = store.ErrTemplateInput
			break
		}
		var made *store.TemplateAccountResult
		if made, err = s.Service.DB.CreateAccountFromTemplate(r.Context(), scope, r.Header.Get("Idempotency-Key"), store.TemplateAccountInput{TemplateID: r.PathValue("template"),
			TemplateRevision: in.TemplateRevision, ID: in.ID, Label: in.Label, CredentialHash: in.CredentialHash}, s.Service.NamespaceMaxEntries); err == nil {
			result = made
			if !made.Replayed {
				status = 201
			}
		}
	default:
		err = store.ErrTemplateInput
	}
	if err != nil {
		failure(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	respond(w, status, result)
}

// templateStatus names each account template refusal.
func templateStatus(err error) (int, string, bool) {
	switch {
	case errors.Is(err, store.ErrTemplateInput):
		return 400, "invalid_account_template", true
	case errors.Is(err, store.ErrTemplateNotFound):
		return 404, "account_template_not_found", true
	case errors.Is(err, store.ErrTemplateRetired):
		return 409, "account_template_retired", true
	}
	return 0, "", false
}

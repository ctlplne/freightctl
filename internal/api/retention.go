package api

import (
	"context"
	"errors"
	"net/http"

	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/ctlplne/freightctl/internal/workflow"
)

// retentionRoutes is the one list the mux registers and the OpenAPI
// contract test compares against docs/api/retention.openapi.json.
var retentionRoutes = []string{
	"GET /v1/tenants/{tenant}/partners/{partner}/retention/policy",
	"PUT /v1/tenants/{tenant}/partners/{partner}/retention/policy",
	"POST /v1/tenants/{tenant}/partners/{partner}/retention/sweep",
	"GET /v1/tenants/{tenant}/partners/{partner}/files/{file}/retention",
	"POST /v1/tenants/{tenant}/partners/{partner}/files/{file}/legal-holds",
	"POST /v1/tenants/{tenant}/partners/{partner}/files/{file}/deletion",
	"POST /v1/tenants/{tenant}/partners/{partner}/legal-holds/{hold}/release",
}

type legalHoldRequest struct {
	CaseReference string `json:"case_reference"`
}

type fileDeletionRequest struct {
	Reason string `json:"reason"`
}

type retentionSweepRequest struct {
	Limit int `json:"limit"`
}

// retention serves the policy, per-file view, legal holds, deletion and the
// expiry sweep. Every route runs the same store/custody call as the CLI, so
// the database re-checks authority, holds, the minimum period and in-use
// state no matter which surface asked.
func (s *Server) retention(w http.ResponseWriter, r *http.Request) {
	identity, err := scope(r)
	if err != nil {
		failure(w, err)
		return
	}
	ctx, key := r.Context(), r.Header.Get("Idempotency-Key")
	var result any
	switch r.Pattern {
	case "GET /v1/tenants/{tenant}/partners/{partner}/retention/policy":
		result, err = s.Service.DB.RetentionPolicy(ctx, identity)
	case "PUT /v1/tenants/{tenant}/partners/{partner}/retention/policy":
		var request store.RetentionPolicyCommand
		if err = workflowInput(w, r, &request); err == nil {
			result, err = s.Service.DB.SetRetentionPolicy(ctx, identity, key, request)
		}
	case "GET /v1/tenants/{tenant}/partners/{partner}/files/{file}/retention":
		result, err = s.Service.DB.FileRetention(ctx, identity, r.PathValue("file"))
	case "POST /v1/tenants/{tenant}/partners/{partner}/files/{file}/legal-holds":
		var request legalHoldRequest
		if err = workflowInput(w, r, &request); err == nil {
			result, err = s.Service.DB.PlaceLegalHold(ctx, identity, key, r.PathValue("file"), request.CaseReference)
		}
	case "POST /v1/tenants/{tenant}/partners/{partner}/legal-holds/{hold}/release":
		result, err = s.Service.DB.ReleaseLegalHold(ctx, identity, key, r.PathValue("hold"))
	case "POST /v1/tenants/{tenant}/partners/{partner}/files/{file}/deletion":
		var request fileDeletionRequest
		if err = workflowInput(w, r, &request); err == nil {
			result, err = s.Service.DeleteFile(ctx, identity, key, r.PathValue("file"), request.Reason)
		}
	case "POST /v1/tenants/{tenant}/partners/{partner}/retention/sweep":
		var request retentionSweepRequest
		if err = workflowInput(w, r, &request); err == nil {
			result, err = s.Service.SweepExpiredFiles(ctx, identity, key, request.Limit)
		}
	default:
		err = store.ErrNotFound
	}
	if errors.Is(err, workflow.ErrInput) {
		err = store.ErrRetentionInput
	}
	if err != nil {
		failure(w, err)
		return
	}
	respond(w, 200, result)
}

// retentionStatus names each retention refusal so a caller knows the next
// action: wait for the period, release the hold, finish the use, or resume.
func retentionStatus(err error) (int, string, bool) {
	var busy *store.InUseError
	switch {
	case errors.Is(err, store.ErrRetentionInput):
		return 400, "invalid_retention_command", true
	case errors.Is(err, store.ErrLegalHold):
		return 409, "legal_hold_active", true
	case errors.Is(err, store.ErrRetentionPeriod):
		return 409, "retention_period_active", true
	case errors.As(err, &busy):
		return 409, "file_in_use_" + busy.Reason, true
	case errors.Is(err, store.ErrFileDeleted):
		return 410, "file_bytes_deleted", true
	case errors.Is(err, custody.ErrDeletionIncomplete):
		return 503, "deletion_incomplete_retry", true
	}
	return 0, "", false
}

// mcpRetention gives agents the same retention calls as HTTPS and CLI under
// their own credential. Deletion must also name the file's SHA-256, so an
// agent can only delete the exact revision it inspected; files are
// immutable, so that binding cannot go stale.
func (s *Server) mcpRetention(ctx context.Context, scope store.Scope, name string, args mcpToolArguments) (any, error) {
	switch name {
	case "freightctl.retention_policy":
		policy, err := s.Service.DB.RetentionPolicy(ctx, scope)
		if err != nil {
			return nil, err
		}
		return map[string]any{"policy": policy}, nil
	case "freightctl.set_retention_policy":
		var request store.RetentionPolicyCommand
		if workflow.Decode(args.Request, &request) != nil {
			return nil, store.ErrRetentionInput
		}
		return s.Service.DB.SetRetentionPolicy(ctx, scope, args.Key, request)
	case "freightctl.file_retention":
		return s.Service.DB.FileRetention(ctx, scope, args.File)
	case "freightctl.place_legal_hold":
		return s.Service.DB.PlaceLegalHold(ctx, scope, args.Key, args.File, args.CaseReference)
	case "freightctl.release_legal_hold":
		return s.Service.DB.ReleaseLegalHold(ctx, scope, args.Key, args.Hold)
	case "freightctl.delete_file_bytes":
		view, err := s.Service.DB.FileRetention(ctx, scope, args.File)
		if err != nil {
			return nil, err
		}
		if view.SHA256 != args.SHA256 {
			return nil, store.ErrRevision
		}
		return s.Service.DeleteFile(ctx, scope, args.Key, args.File, "operator")
	}
	return nil, store.ErrRetentionInput
}

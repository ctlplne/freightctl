package api

import (
	"context"
	"errors"
	"net/http"
	"strconv"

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
	"GET /v1/tenants/{tenant}/partners/{partner}/retention/deletion-ledger",
	"POST /v1/tenants/{tenant}/partners/{partner}/retention/deletion-ledger/reapply",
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

// deletionLedgerReapplyEntry names exact bytes: the file ID plus the size and
// SHA-256 the ledger recorded. Nothing else from the ledger is needed or
// accepted, so a caller cannot smuggle a reason or state into the command.
type deletionLedgerReapplyEntry struct {
	FileID string `json:"file_id"`
	Size   int64  `json:"size_bytes"`
	SHA256 string `json:"sha256"`
}

// deletionLedgerReapplyRequest is one HTTPS batch of a ledger. A whole ledger
// can hold 100000 entries; HTTPS takes it in batches of at most
// maxLedgerReapplyBatch so one request stays inside the 32 KiB control bound.
type deletionLedgerReapplyRequest struct {
	Entries []deletionLedgerReapplyEntry `json:"entries"`
}

const maxLedgerReapplyBatch = 100

// ledgerEntries turns an HTTPS or MCP batch into the custody call's input,
// refusing an empty or oversized batch before any file is looked at.
func ledgerEntries(entries []deletionLedgerReapplyEntry) ([]store.DeletionLedgerEntry, error) {
	if len(entries) < 1 || len(entries) > maxLedgerReapplyBatch {
		return nil, store.ErrRetentionInput
	}
	out := make([]store.DeletionLedgerEntry, 0, len(entries))
	for _, e := range entries {
		out = append(out, store.DeletionLedgerEntry{FileID: e.FileID, Size: e.Size, SHA256: e.SHA256})
	}
	return out, nil
}

// ledgerPage reads the strict paging query: limit 1..1000 (default 100) and
// an optional file ID cursor.
func ledgerPage(r *http.Request) (string, int, error) {
	query := r.URL.Query()
	for name, values := range query {
		if (name != "after" && name != "limit") || len(values) != 1 {
			return "", 0, store.ErrRetentionInput
		}
	}
	limit := 100
	if raw, ok := query["limit"]; ok {
		n, err := strconv.Atoi(raw[0])
		if err != nil || strconv.Itoa(n) != raw[0] {
			return "", 0, store.ErrRetentionInput
		}
		limit = n
	}
	after := query.Get("after")
	if _, ok := query["after"]; ok && after == "" {
		return "", 0, store.ErrRetentionInput
	}
	return after, limit, nil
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
	case "GET /v1/tenants/{tenant}/partners/{partner}/retention/deletion-ledger":
		var after string
		var limit int
		if after, limit, err = ledgerPage(r); err == nil {
			result, err = s.Service.DB.DeletionLedger(ctx, identity, after, limit)
		}
	case "POST /v1/tenants/{tenant}/partners/{partner}/retention/deletion-ledger/reapply":
		var request deletionLedgerReapplyRequest
		var entries []store.DeletionLedgerEntry
		if err = workflowInput(w, r, &request); err == nil {
			if entries, err = ledgerEntries(request.Entries); err == nil {
				result, err = s.Service.ReapplyDeletions(ctx, identity, key, entries)
			}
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
	case "freightctl.deletion_ledger":
		limit := args.Limit
		if limit == 0 {
			limit = 20
		}
		if limit < 1 || limit > 100 {
			return nil, store.ErrRetentionInput
		}
		return s.Service.DB.DeletionLedger(ctx, scope, args.After, limit)
	case "freightctl.reapply_deletion_ledger":
		entries, err := ledgerEntries(args.Entries)
		if err != nil {
			return nil, err
		}
		return s.Service.ReapplyDeletions(ctx, scope, args.Key, entries)
	}
	return nil, store.ErrRetentionInput
}

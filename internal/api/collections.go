package api

import (
	"errors"
	"net/http"
	"strconv"

	"github.com/ctlplne/freightctl/internal/workflow"
)

// collectionRoutes pairs each workflow-collection route with its handler
// (collection, routing or handoff) and action. The mux registers exactly
// these, and the contract test compares the patterns against
// docs/api/workflow-collections.openapi.json. The exchange-source read has
// its own contract and registration.
var collectionRoutes = []struct{ pattern, kind, action string }{
	{"GET /v1/tenants/{tenant}/partners/{partner}/workflow-collection-connections", "collection", "connections"},
	{"GET /v1/tenants/{tenant}/partners/{partner}/workflow-collection-workflows", "collection", "workflows"},
	{"POST /v1/tenants/{tenant}/partners/{partner}/workflow-collections/preview", "collection", "preview"},
	{"POST /v1/tenants/{tenant}/partners/{partner}/workflow-collections", "collection", "start"},
	{"GET /v1/tenants/{tenant}/partners/{partner}/workflow-collections", "collection", "list"},
	{"GET /v1/tenants/{tenant}/partners/{partner}/workflow-collections/{collection}", "collection", "status"},
	{"POST /v1/tenants/{tenant}/partners/{partner}/workflow-collections/{collection}/routing/preview", "routing", "preview"},
	{"POST /v1/tenants/{tenant}/partners/{partner}/workflow-collections/{collection}/handoffs/preview", "handoff", "preview"},
	{"GET /v1/tenants/{tenant}/partners/{partner}/workflow-collections/{collection}/handoffs", "handoff", "history"},
	{"GET /v1/tenants/{tenant}/partners/{partner}/workflow-collections/{collection}/handoffs/receipts/{receipt}/result", "handoff", "receipt"},
	{"POST /v1/tenants/{tenant}/partners/{partner}/workflow-collections/{collection}/handoffs/proposals", "handoff", "propose"},
	{"GET /v1/tenants/{tenant}/partners/{partner}/workflow-collections/{collection}/handoffs/{handoff}", "handoff", "status"},
	{"POST /v1/tenants/{tenant}/partners/{partner}/workflow-collections/{collection}/routing/inputs/{input}/preview", "routing", "input-preview"},
	{"POST /v1/tenants/{tenant}/partners/{partner}/workflow-collections/{collection}/routing/proposals", "routing", "propose"},
	{"GET /v1/tenants/{tenant}/partners/{partner}/workflow-collections/{collection}/routing", "routing", "history"},
	{"GET /v1/tenants/{tenant}/partners/{partner}/workflow-collections/{collection}/routing/current", "routing", "current"},
	{"GET /v1/tenants/{tenant}/partners/{partner}/workflow-collections/{collection}/routing/receipts/{receipt}/result", "routing", "receipt"},
	{"GET /v1/tenants/{tenant}/partners/{partner}/workflow-collections/{collection}/routing/{routing}/details", "routing", "details"},
	{"GET /v1/tenants/{tenant}/partners/{partner}/workflow-collections/{collection}/routing/{routing}", "routing", "status"},
	{"POST /v1/tenants/{tenant}/partners/{partner}/workflow-collections/{collection}/handoffs/{handoff}/approve", "handoff", "approve"},
	{"POST /v1/tenants/{tenant}/partners/{partner}/workflow-collections/{collection}/handoffs/{handoff}/cancel", "handoff", "cancel"},
	{"POST /v1/tenants/{tenant}/partners/{partner}/workflow-collections/{collection}/handoffs/{handoff}/execute", "handoff", "execute"},
	{"POST /v1/tenants/{tenant}/partners/{partner}/workflow-collections/{collection}/routing/{routing}/approve", "routing", "approve"},
	{"POST /v1/tenants/{tenant}/partners/{partner}/workflow-collections/{collection}/routing/{routing}/revoke", "routing", "revoke"},
	{"POST /v1/tenants/{tenant}/partners/{partner}/workflow-collections/{collection}/routing/{routing}/withdraw", "routing", "withdraw"},
	{"POST /v1/tenants/{tenant}/partners/{partner}/workflow-collections/{collection}/work", "collection", "work"},
	{"POST /v1/tenants/{tenant}/partners/{partner}/workflow-collections/{collection}/refresh", "collection", "refresh"},
	{"POST /v1/tenants/{tenant}/partners/{partner}/workflow-collections/{collection}/cancel", "collection", "cancel"},
}

func (s *Server) collection(action string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		identity, e := scope(r)
		if e != nil {
			failure(w, e)
			return
		}
		service := &workflow.Service{Custody: s.Service, Limit: requestLimit}
		var out any
		limit := 20
		if text := r.URL.Query().Get("limit"); text != "" {
			limit, e = strconv.Atoi(text)
			if e != nil {
				fail(w, 400, "invalid_workflow_collection")
				return
			}
		}
		switch action {
		case "exchange-source":
			out, e = service.InspectCollectedExchangeSource(r.Context(), identity, r.PathValue("collection"), r.PathValue("input"))
		case "preview":
			var x workflow.CollectionSelection
			if e = workflowInput(w, r, &x); e == nil {
				out, e = service.PreviewCollection(r.Context(), identity, x)
			}
		case "start":
			var x workflow.CollectionStartRequest
			if e = workflowInput(w, r, &x); e == nil {
				out, e = service.StartCollection(r.Context(), identity, r.Header.Get("Idempotency-Key"), x)
			}
		case "status":
			out, e = service.CollectionStatus(r.Context(), identity, r.PathValue("collection"))
		case "list":
			out, e = service.Collections(r.Context(), identity, r.URL.Query().Get("after"), limit)
		case "work":
			var x workflow.CollectionWorkRequest
			if e = workflowInput(w, r, &x); e == nil {
				e = s.errand(r.Context())
			}
			if e == nil {
				out, e = service.WorkCollection(r.Context(), identity, r.PathValue("collection"), r.Header.Get("Idempotency-Key"), x)
			}
		case "connections":
			out, e = service.CollectionConnections(r.Context(), identity, r.URL.Query().Get("after"), limit)
		case "workflows":
			out, e = service.CollectionWorkflows(r.Context(), identity, r.URL.Query().Get("after"), limit)
		default:
			var x workflow.Decision
			if e = workflowInput(w, r, &x); e == nil {
				if action == "cancel" {
					out, e = service.CancelCollection(r.Context(), identity, r.PathValue("collection"), r.Header.Get("Idempotency-Key"), x)
				} else {
					out, e = service.RefreshCollection(r.Context(), identity, r.PathValue("collection"), r.Header.Get("Idempotency-Key"), x)
				}
			}
		}
		if errors.Is(e, workflow.ErrInput) {
			fail(w, 400, "invalid_workflow_collection")
			return
		}
		if e != nil {
			failure(w, e)
			return
		}
		respond(w, 200, out)
	}
}

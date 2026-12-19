package api

import (
	"net/http"
	"net/url"
)

// namespaceRevisionRoutes is the published-revision history of one file.
var namespaceRevisionRoutes = []string{"GET /v1/tenants/{tenant}/partners/{partner}/namespace/revisions"}

// namespaceRevisions lists the revisions published at one file path, newest
// first, with the same authority as reading the file.
func (s *Server) namespaceRevisions(w http.ResponseWriter, r *http.Request) {
	identity, err := scope(r)
	if err != nil {
		failure(w, err)
		return
	}
	// A canonical path is at most 1024 UTF-8 bytes (at most 3072 URL bytes).
	if len(r.URL.RawQuery) > 4<<10 {
		fail(w, 400, "invalid_namespace_revision_query")
		return
	}
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || len(query) != 1 || len(query["path"]) != 1 || query.Get("path") == "" {
		fail(w, 400, "invalid_namespace_revision_query")
		return
	}
	result, err := s.Service.ReadEntryRevisions(r.Context(), identity, query.Get("path"))
	if err != nil {
		failure(w, err)
		return
	}
	respond(w, 200, result)
}

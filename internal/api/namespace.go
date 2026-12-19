package api

import (
	"mime"
	"net/http"
	"path"
	"strconv"

	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/store"
)

func (s *Server) identity(w http.ResponseWriter, r *http.Request) {
	identity, err := scope(r)
	if err != nil {
		failure(w, err)
		return
	}
	info, err := s.Service.DB.Identity(r.Context(), identity)
	if err != nil {
		failure(w, err)
		return
	}
	respond(w, 200, info)
}

// namespaceRoutes are the folder-and-file routes the contract test compares
// against docs/api/namespace.openapi.json: one typed command, stat, list,
// search, and a file read and write by path.
var namespaceRoutes = []string{
	"POST /v1/tenants/{tenant}/partners/{partner}/namespace/commands",
	"GET /v1/tenants/{tenant}/partners/{partner}/namespace/stat",
	"GET /v1/tenants/{tenant}/partners/{partner}/namespace/entries",
	"GET /v1/tenants/{tenant}/partners/{partner}/namespace/search",
	"GET /v1/tenants/{tenant}/partners/{partner}/namespace/file",
	"PUT /v1/tenants/{tenant}/partners/{partner}/namespace/file",
}

// fileUploadResult answers a file write (by path or not): the accepted revision,
// whether this answered an earlier identical request, and how durable the
// acceptance is.
type fileUploadResult struct {
	File       *store.File `json:"file"`
	Replayed   bool        `json:"replayed"`
	Acceptance string      `json:"acceptance"`
}

func (s *Server) pathCommand(w http.ResponseWriter, r *http.Request) {
	identity, err := scope(r)
	if err != nil {
		failure(w, err)
		return
	}
	var command store.PathCommand
	if err = boundedControlInput(w, r, 16<<10, &command); err != nil {
		fail(w, 400, "invalid_path_command")
		return
	}
	result, err := s.Service.PathCommand(r.Context(), identity, r.Header.Get("Idempotency-Key"), command)
	if err != nil {
		failure(w, err)
		return
	}
	respond(w, 200, result)
}
func (s *Server) statPath(w http.ResponseWriter, r *http.Request) {
	identity, err := scope(r)
	if err != nil {
		failure(w, err)
		return
	}
	entry, err := s.Service.StatPath(r.Context(), identity, r.URL.Query().Get("path"))
	if err != nil {
		failure(w, err)
		return
	}
	respond(w, 200, entry)
}
func (s *Server) listPath(w http.ResponseWriter, r *http.Request) {
	identity, err := scope(r)
	if err != nil {
		failure(w, err)
		return
	}
	limit := 100
	if value := r.URL.Query().Get("limit"); value != "" {
		limit, err = strconv.Atoi(value)
		if err != nil {
			fail(w, 400, "invalid_page_limit")
			return
		}
	}
	page, err := s.Service.ListPath(r.Context(), identity, r.URL.Query().Get("path"), r.URL.Query().Get("after"), limit)
	if err != nil {
		failure(w, err)
		return
	}
	respond(w, 200, page)
}

// searchPath finds files and folders by name below a folder, each shown
// only where listing its own folder would show it.
func (s *Server) searchPath(w http.ResponseWriter, r *http.Request) {
	identity, err := scope(r)
	if err != nil {
		failure(w, err)
		return
	}
	limit := 50
	if value := r.URL.Query().Get("limit"); value != "" {
		if limit, err = strconv.Atoi(value); err != nil || limit < 1 || limit > store.SearchMaxResults {
			fail(w, 400, "invalid_page_limit")
			return
		}
	}
	path := r.URL.Query().Get("path")
	if path == "" {
		path = "/"
	}
	page, err := s.Service.SearchPath(r.Context(), identity, path, r.URL.Query().Get("q"), r.URL.Query().Get("after"), limit)
	if err != nil {
		failure(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	respond(w, 200, page)
}
func (s *Server) downloadPath(w http.ResponseWriter, r *http.Request) {
	identity, err := scope(r)
	if err != nil {
		requestFailure(w, r, err)
		return
	}
	file, data, err := s.Service.OpenPathReader(r.Context(), identity, r.URL.Query().Get("path"))
	if err != nil {
		requestFailure(w, r, err)
		return
	}
	defer data.Close()
	serveArtifactRevision(w, r, file, data, mime.FormatMediaType("attachment", map[string]string{"filename": path.Base(r.URL.Query().Get("path"))}))
}
func (s *Server) uploadPath(w http.ResponseWriter, r *http.Request) {
	identity, err := scope(r)
	if err != nil {
		failure(w, err)
		return
	}
	size, err := strconv.ParseInt(r.Header.Get("X-File-Size"), 10, 64)
	if err != nil {
		failure(w, custody.ErrInput)
		return
	}
	if r.ContentLength >= 0 && r.ContentLength != size {
		failure(w, custody.ErrInput)
		return
	}
	target := custody.UploadTarget{Path: r.URL.Query().Get("path")}
	if value := r.Header.Get("If-Match-Revision"); value != "" {
		revision, err := strconv.ParseInt(value, 10, 64)
		if err != nil || revision < 1 {
			fail(w, 400, "invalid_expected_revision")
			return
		}
		target.ExpectedRevision = &revision
	}
	r.Body = http.MaxBytesReader(w, r.Body, s.Service.MaxFile+1)
	file, replay, err := s.Service.AcceptAt(r.Context(), identity, r.Header.Get("Idempotency-Key"), size, r.Header.Get("X-Content-SHA256"), r.Body, target)
	if err != nil {
		failure(w, err)
		return
	}
	status := 201
	if replay {
		status = 200
	}
	respond(w, status, fileUploadResult{File: file, Replayed: replay, Acceptance: custody.Acceptance(file)})
}

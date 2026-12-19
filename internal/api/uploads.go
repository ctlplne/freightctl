package api

import (
	"bytes"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/ctlplne/freightctl/internal/custody"
)

// uploadRoutes are the byte-carrying routes the contract test compares
// against docs/api/uploads.openapi.json: a whole file in one request, a
// file read by ID, resumable upload sessions, and the same sessions through
// the stock tus 1.0 protocol (HEAD, PATCH, OPTIONS).
var uploadRoutes = []string{
	"POST /v1/tenants/{tenant}/partners/{partner}/files",
	"GET /v1/tenants/{tenant}/partners/{partner}/files/{file}",
	"GET /v1/tenants/{tenant}/partners/{partner}/uploads",
	"POST /v1/tenants/{tenant}/partners/{partner}/uploads",
	"GET /v1/tenants/{tenant}/partners/{partner}/uploads/{upload}",
	"PATCH /v1/tenants/{tenant}/partners/{partner}/uploads/{upload}",
	"POST /v1/tenants/{tenant}/partners/{partner}/uploads/{upload}/complete",
	"POST /v1/tenants/{tenant}/partners/{partner}/uploads/{upload}/abort",
	"HEAD /v1/tenants/{tenant}/partners/{partner}/tus/uploads/{upload}",
	"PATCH /v1/tenants/{tenant}/partners/{partner}/tus/uploads/{upload}",
	"OPTIONS /v1/tenants/{tenant}/partners/{partner}/tus/uploads/{upload}",
}

func (s *Server) listUploads(w http.ResponseWriter, r *http.Request) {
	identity, err := scope(r)
	if err != nil {
		failure(w, err)
		return
	}
	limit := 50
	if value := r.URL.Query().Get("limit"); value != "" {
		limit, err = strconv.Atoi(value)
		if err != nil {
			fail(w, 400, "invalid_page_limit")
			return
		}
	}
	result, err := s.Service.ListUploads(r.Context(), identity, r.URL.Query().Get("after"), limit)
	if err != nil {
		failure(w, err)
		return
	}
	respond(w, 200, result)
}

func (s *Server) createUpload(w http.ResponseWriter, r *http.Request) {
	identity, err := scope(r)
	if err != nil {
		failure(w, err)
		return
	}
	var input custody.CreateUpload
	if err = boundedControlInput(w, r, 16<<10, &input); err != nil {
		fail(w, 400, "invalid_upload_session")
		return
	}
	result, err := s.Service.CreateUpload(r.Context(), identity, r.Header.Get("Idempotency-Key"), input)
	if err != nil {
		failure(w, err)
		return
	}
	status := http.StatusCreated
	if result.Replayed {
		status = http.StatusOK
	}
	respond(w, status, result)
}
func (s *Server) uploadStatus(w http.ResponseWriter, r *http.Request) {
	identity, err := scope(r)
	if err != nil {
		failure(w, err)
		return
	}
	result, err := s.Service.UploadStatus(r.Context(), identity, r.PathValue("upload"))
	if err != nil {
		failure(w, err)
		return
	}
	respond(w, 200, result)
}

// uploadBodySlots bounds upload bodies held in memory at once (at most
// 16 x 8 MiB); uploadLanesPerCredential bounds one credential's share, so
// one accelerated sender cannot take every lane from other senders.
const uploadBodySlots, uploadLanesPerCredential = 16, 8

func uploadBodyRequest(r *http.Request) bool {
	if r.Method != http.MethodPatch {
		return false
	}
	p := strings.Split(r.URL.Path, "/")
	return len(p) == 8 && p[0] == "" && p[1] == "v1" && p[2] == "tenants" && p[4] == "partners" && p[6] == "uploads" && p[7] != ""
}

// downloadRangeSlots bounds ranged file reads in flight. Each holds one
// 256 KiB read window, not the range, so the pool bounds connections and
// authority checks rather than memory.
const downloadRangeSlots = 16

// downloadRangeRequest is a ranged GET of one file revision: a lane of an
// accelerated download, or any client resuming a download.
func downloadRangeRequest(r *http.Request) bool {
	if r.Method != http.MethodGet || len(r.Header.Values("Range")) == 0 {
		return false
	}
	p := strings.Split(r.URL.Path, "/")
	return len(p) == 8 && p[0] == "" && p[1] == "v1" && p[2] == "tenants" && p[4] == "partners" && p[6] == "files" && p[7] != ""
}

// takeLane admits one more concurrent body for this credential, or says no.
func (s *Server) takeLane(key string) (func(), bool) {
	s.laneMu.Lock()
	defer s.laneMu.Unlock()
	if s.lanes[key] >= uploadLanesPerCredential {
		return nil, false
	}
	s.lanes[key]++
	return func() {
		s.laneMu.Lock()
		defer s.laneMu.Unlock()
		if s.lanes[key]--; s.lanes[key] <= 0 {
			delete(s.lanes, key)
		}
	}, true
}

func headerInt(r *http.Request, name string) (int64, bool) {
	raw := r.Header.Get(name)
	if raw == "" || len(raw) > 19 || len(r.Header.Values(name)) != 1 {
		return 0, false
	}
	for _, c := range raw {
		if c < '0' || c > '9' {
			return 0, false
		}
	}
	v, err := strconv.ParseInt(raw, 10, 64)
	return v, err == nil
}

func (s *Server) appendUpload(w http.ResponseWriter, r *http.Request) {
	identity, err := scope(r)
	if err != nil {
		failure(w, err)
		return
	}
	offset, ok := headerInt(r, "Upload-Offset")
	if !ok {
		failure(w, custody.ErrInput)
		return
	}
	size, ok := headerInt(r, "X-File-Size")
	if !ok || size < 1 || size > custody.MaxUploadChunk || r.ContentLength >= 0 && r.ContentLength != size {
		failure(w, custody.ErrInput)
		return
	}
	release, ok := s.takeLane(identity.TokenHash + "|" + identity.BrowserSessionHash)
	if !ok {
		w.Header().Set("Retry-After", "1")
		fail(w, http.StatusServiceUnavailable, "upload_lanes_busy")
		return
	}
	defer release()
	// Authority, the open session and the segment's exact place are checked
	// before any body byte is buffered, so an unauthorized or misplaced
	// request costs no memory.
	u, err := s.Service.WritableUploadStatus(r.Context(), identity, r.PathValue("upload"))
	if err != nil {
		failure(w, err)
		return
	}
	if u.SegmentSize > 0 && size != custody.SegmentLength(u.SegmentSize, u.ExpectedSize, offset) {
		failure(w, custody.ErrInput)
		return
	}
	// The body is read at network speed with no database lock held; only
	// then does the service stage it from memory under its locks.
	data := make([]byte, size)
	defer clear(data)
	body := http.MaxBytesReader(w, r.Body, size)
	if _, err = io.ReadFull(body, data); err != nil {
		failure(w, custody.ErrInput)
		return
	}
	if n, _ := body.Read(make([]byte, 1)); n != 0 {
		failure(w, custody.ErrInput)
		return
	}
	result, err := s.Service.AppendUpload(r.Context(), identity, r.PathValue("upload"), r.Header.Get("Idempotency-Key"), offset, size, r.Header.Get("X-Content-SHA256"), bytes.NewReader(data))
	if err != nil {
		failure(w, err)
		return
	}
	w.Header().Set("Upload-Offset", strconv.FormatInt(result.Upload.Offset, 10))
	respond(w, 200, result)
}
func (s *Server) completeUpload(w http.ResponseWriter, r *http.Request) { s.uploadAction(w, r, false) }
func (s *Server) abortUpload(w http.ResponseWriter, r *http.Request)    { s.uploadAction(w, r, true) }
func (s *Server) uploadAction(w http.ResponseWriter, r *http.Request, abort bool) {
	identity, err := scope(r)
	if err != nil {
		failure(w, err)
		return
	}
	// These actions have no request body; do not silently ignore extra commands.
	r.Body = http.MaxBytesReader(w, r.Body, 1)
	body, err := io.ReadAll(r.Body)
	if err != nil || len(body) != 0 {
		failure(w, custody.ErrInput)
		return
	}
	var result *custody.UploadResult
	if abort {
		result, err = s.Service.AbortUpload(r.Context(), identity, r.PathValue("upload"), r.Header.Get("Idempotency-Key"))
	} else {
		result, err = s.Service.CompleteUpload(r.Context(), identity, r.PathValue("upload"), r.Header.Get("Idempotency-Key"))
	}
	if err != nil {
		failure(w, err)
		return
	}
	respond(w, 200, result)
}

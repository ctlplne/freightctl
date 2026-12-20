package api

import (
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"

	"github.com/ctlplne/freightctl/internal/store"
)

// shareRoutes are the creator's routes, under ordinary credential or
// browser-session authority. sharedRoutes are the recipient's: the link
// secret is the only authority, so they ignore any session cookie. Both
// lists feed the mux and the OpenAPI contract test.
var shareRoutes = []string{
	"POST /v1/tenants/{tenant}/partners/{partner}/shares",
	"GET /v1/tenants/{tenant}/partners/{partner}/shares",
	"GET /v1/tenants/{tenant}/partners/{partner}/shares/{share}",
	"POST /v1/tenants/{tenant}/partners/{partner}/shares/{share}/recall",
}

var sharedRoutes = []string{
	"POST /v1/shared/{tenant}/{partner}/{share}/retrievals",
	"GET /v1/shared/{tenant}/{partner}/{share}/retrievals/{retrieval}",
}

const (
	shareSecretCookie = "freightctl_share"
	shareSecretHeader = "X-Freightctl-Share-Secret"
)

// ShareAdmission is what a recipient gets for a correct passcode: one
// download is used, and Download is a 60-second, single-use ticket.
type ShareAdmission struct {
	RetrievalID        string `json:"retrieval_id"`
	Download           string `json:"download"`
	TicketSeconds      int    `json:"ticket_seconds"`
	FileName           string `json:"file_name"`
	FileSize           int64  `json:"file_size"`
	FileSHA256         string `json:"file_sha256"`
	DownloadsRemaining int    `json:"downloads_remaining"`
}

type shareAdmissionRequest struct {
	Secret   string `json:"secret"`
	Passcode string `json:"passcode"`
}

type shareList struct {
	Shares []store.Share `json:"shares"`
	Limit  int           `json:"limit"`
}

func (s *Server) shares(w http.ResponseWriter, r *http.Request) {
	scope, err := scope(r)
	if err != nil {
		failure(w, err)
		return
	}
	key := r.Header.Get("Idempotency-Key")
	var result any
	status := 200
	switch r.Pattern {
	case shareRoutes[0]:
		var in store.ShareInput
		if boundedControlInput(w, r, 2<<10, &in) != nil {
			err = store.ErrShareInput
			break
		}
		var issue *store.ShareIssue
		if issue, err = s.Service.DB.CreateShare(r.Context(), scope, key, in); err == nil {
			result = issue
			if !issue.Replayed {
				status = 201
			}
		}
	case shareRoutes[1]:
		var list []store.Share
		if list, err = s.Service.DB.Shares(r.Context(), scope); err == nil {
			result = shareList{Shares: list, Limit: 100}
		}
	case shareRoutes[2]:
		result, err = s.Service.DB.ShareStatus(r.Context(), scope, r.PathValue("share"))
	case shareRoutes[3]:
		if !noBrowserBody(w, r) {
			err = store.ErrShareInput
		} else {
			result, err = s.Service.DB.RecallShare(r.Context(), scope, key, r.PathValue("share"))
		}
	default:
		err = store.ErrShareInput
	}
	if err != nil {
		failure(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	respond(w, status, result)
}

func (s *Server) shareSlot(w http.ResponseWriter) bool {
	select {
	case s.shareSlots <- struct{}{}:
		return true
	default:
		w.Header().Set("Retry-After", "5")
		fail(w, 503, "share_capacity_busy")
		return false
	}
}

// admitShare checks the link secret and passcode. The secret also comes back
// as a short-lived HttpOnly cookie scoped to this one link's path, so the
// browser's native download (an ordinary GET navigation) can present it.
func (s *Server) admitShare(w http.ResponseWriter, r *http.Request) {
	if !s.shareSlot(w) {
		return
	}
	defer func() { <-s.shareSlots }()
	w.Header().Set("Cache-Control", "no-store")
	var in shareAdmissionRequest
	if boundedControlInput(w, r, 1<<10, &in) != nil {
		failure(w, store.ErrShareInput)
		return
	}
	tenant, partner, id := r.PathValue("tenant"), r.PathValue("partner"), r.PathValue("share")
	share, retrieval, err := s.Service.AdmitShareRetrieval(r.Context(), tenant, partner, id, in.Secret, in.Passcode)
	if err != nil {
		failure(w, err)
		return
	}
	base := "/v1/shared/" + tenant + "/" + partner + "/" + id + "/"
	http.SetCookie(w, &http.Cookie{Name: shareSecretCookie, Value: in.Secret, Path: base, MaxAge: int(store.ShareTicket.Seconds()), HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode})
	respond(w, 200, ShareAdmission{RetrievalID: retrieval, Download: base + "retrievals/" + retrieval, TicketSeconds: int(store.ShareTicket.Seconds()),
		FileName: share.FileName, FileSize: share.FileSize, FileSHA256: share.FileSHA256, DownloadsRemaining: share.MaxDownloads - share.Downloads})
}

// countingWriter counts bytes the connection accepted.
type countingWriter struct {
	w io.Writer
	n int64
}

func (c *countingWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

// resumeOffset reads a resume request: only "Range: bytes=N-" (what curl -C
// and browser download managers send) is understood. Any other Range form
// is ignored, as HTTP allows, and so is a Range whose If-Range names
// another file.
func resumeOffset(r *http.Request) (int64, bool) {
	v := r.Header.Get("Range")
	if !strings.HasPrefix(v, "bytes=") || !strings.HasSuffix(v, "-") || len(r.Header.Values("Range")) != 1 {
		return 0, false
	}
	digits := v[len("bytes=") : len(v)-1]
	if digits == "" || len(digits) > 18 || strings.Trim(digits, "0123456789") != "" {
		return 0, false
	}
	var n int64
	for _, c := range digits {
		n = n*10 + int64(c-'0')
	}
	return n, true
}

// streamShare spends the ticket and sends the verified revision. A
// retrieval cut part way may continue with "Range: bytes=N-" from no later
// than the bytes already sent (206 Partial Content), within the limits of
// store.ResumeShareStream; it is the same download, not another one.
func (s *Server) streamShare(w http.ResponseWriter, r *http.Request) {
	if !s.shareSlot(w) {
		return
	}
	defer func() { <-s.shareSlots }()
	w.Header().Set("Cache-Control", "no-store")
	secret := r.Header.Get(shareSecretHeader)
	if secret == "" {
		if c, err := r.Cookie(shareSecretCookie); err == nil {
			secret = c.Value
		}
	}
	tenant, partner, id := r.PathValue("tenant"), r.PathValue("partner"), r.PathValue("share")
	offset, resume := resumeOffset(r)
	stream, err := s.Service.OpenShareStreamFrom(r.Context(), tenant, partner, id, secret, r.PathValue("retrieval"), offset, resume)
	if err != nil {
		failure(w, err)
		return
	}
	// The link is bound to one immutable revision, so its digest is a strong
	// validator: a client holding bytes of anything else must start over.
	etag := `"` + stream.File.SHA256 + `"`
	if ifRange := r.Header.Get("If-Range"); resume && ifRange != "" && ifRange != etag {
		_ = stream.Finish(0)
		failure(w, store.ErrShareRange)
		return
	}
	h := w.Header()
	h.Set("Content-Type", "application/octet-stream")
	h.Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": stream.Name}))
	h.Set("Content-Length", formatSize(stream.File.Size-stream.Offset))
	h.Set("Accept-Ranges", "bytes")
	h.Set("ETag", etag)
	h.Set("X-Content-SHA256", stream.File.SHA256)
	h.Set("X-File-Revision-ID", stream.File.ID)
	h.Set("Content-Security-Policy", "default-src 'none'; sandbox")
	h.Set("X-Content-Type-Options", "nosniff")
	// The ticket is spent; drop the secret cookie as the bytes go out.
	http.SetCookie(w, &http.Cookie{Name: shareSecretCookie, Value: "", Path: "/v1/shared/" + tenant + "/" + partner + "/" + id + "/", MaxAge: -1, HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode})
	status := 200
	if resume && stream.File.Size > 0 {
		status = 206
		h.Set("Content-Range", "bytes "+formatSize(stream.Offset)+"-"+formatSize(stream.File.Size-1)+"/"+formatSize(stream.File.Size))
	}
	w.WriteHeader(status)
	// 256 KiB is the largest bounded read; each read rechecks authority.
	counter := &countingWriter{w: w}
	_, _ = io.CopyBuffer(counter, io.NewSectionReader(stream.Reader, stream.Offset, stream.File.Size-stream.Offset), make([]byte, 256<<10))
	if err = stream.Finish(counter.n); err != nil {
		s.log.Warn("share retrieval outcome not recorded", "share_id", id, "retrieval_id", stream.Retrieval, "error", err.Error())
	}
}

func formatSize(n int64) string {
	var b [20]byte
	i := len(b)
	if n == 0 {
		return "0"
	}
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

// shareStatus names each refusal so the recipient or creator knows the next
// step.
func shareStatus(err error) (int, string, bool) {
	switch {
	case errors.Is(err, store.ErrShareInput):
		return 400, "invalid_share_command", true
	case errors.Is(err, store.ErrShareNotFound):
		return 404, "share_not_found", true
	case errors.Is(err, store.ErrSharePasscode):
		return 401, "share_passcode_rejected", true
	case errors.Is(err, store.ErrShareLimit):
		return 429, "share_limit", true
	case errors.Is(err, store.ErrShareExpired):
		return 410, "share_expired", true
	case errors.Is(err, store.ErrShareUsedUp):
		return 410, "share_used_up", true
	case errors.Is(err, store.ErrShareRecalled):
		return 410, "share_recalled", true
	case errors.Is(err, store.ErrShareLocked):
		return 410, "share_locked", true
	case errors.Is(err, store.ErrShareTicket):
		return 410, "share_ticket_expired", true
	case errors.Is(err, store.ErrShareRange):
		return 416, "share_range_not_satisfiable", true
	case errors.Is(err, store.ErrShareUnavailable):
		return 410, "share_unavailable", true
	}
	return 0, "", false
}

func sharedPath(path string) bool { return strings.HasPrefix(path, "/v1/shared/") }

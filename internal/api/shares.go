package api

import (
	"context"
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"
	"time"

	"github.com/ctlplne/freightctl/internal/custody"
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
	// MailDomains are the recipient domains freightctl may email a link to;
	// absent when this server does not email links.
	MailDomains []string `json:"mail_domains,omitempty"`
}

var (
	errShareMailUnavailable = errors.New("this server does not email links")
	errShareMailRecipient   = errors.New("this server may not email a link to that address")
	errShareMailFailed      = errors.New("the link's email was not sent, so the link was recalled")
)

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
		if in.MailTo == "" {
			issue, err = s.Service.DB.CreateShare(r.Context(), scope, key, in)
		} else if s.linkMail == nil {
			err = errShareMailUnavailable
		} else if !s.linkMail.Allowed(in.MailTo) {
			err = errShareMailRecipient
		} else if issue, err = s.Service.DB.CreateMailedShare(r.Context(), scope, key, in, s.linkMail.Domain()); err == nil && !issue.Replayed {
			err = s.mailShare(r.Context(), scope, issue)
		}
		if err == nil {
			result = issue
			if !issue.Replayed {
				status = 201
			}
		}
	case shareRoutes[1]:
		var list []store.Share
		if list, err = s.Service.DB.Shares(r.Context(), scope); err == nil {
			answer := shareList{Shares: list, Limit: 100}
			if s.linkMail != nil {
				answer.MailDomains = s.linkMail.RecipientDomains
			}
			result = answer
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

// mailShare emails a freshly issued link through the configured relay and
// settles its attempt. On the relay's 250 the attempt becomes "sent" and the
// link opens. On a refusal or no answer the link is recalled first, then the
// attempt is settled "recalled" with the outcome: freightctl never leaves a
// working link somewhere it cannot account for. Both steps outlive a client
// that gave up waiting.
func (s *Server) mailShare(ctx context.Context, scope store.Scope, issue *store.ShareIssue) error {
	sh := issue.Share
	to := sh.Mail.Address
	status, err := s.linkMail.Send(ctx, to, func(now time.Time) []byte {
		return s.linkMail.ShareMessage(to, issue.MailNotification(), scope.Tenant, scope.Partner, issue.Secret, sh, now)
	})
	settle, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
	defer cancel()
	if err == nil && status == 250 {
		if err = s.Service.DB.SettleShareMail(settle, scope, sh.ID, "sent", "250 accepted"); err != nil {
			s.log.ErrorContext(ctx, "share mail sent but not settled", "event", "share_mail_settle_failed", "share", sh.ID)
			return err
		}
		issue.Share.Mail.State, issue.Share.Mail.Outcome = "sent", "250 accepted"
		s.log.InfoContext(ctx, "share link mailed", "event", "share_mail_sent", "share", sh.ID)
		return nil
	}
	outcome := "relay_unavailable"
	if err == nil {
		outcome = "relay_refused"
	}
	if _, rerr := s.Service.DB.RecallShare(settle, scope, "share-mail-recall:"+sh.ID, sh.ID); rerr != nil && !errors.Is(rerr, store.ErrShareRecalled) {
		s.log.ErrorContext(ctx, "share mail failed and the link was not recalled", "event", "share_mail_recall_failed", "share", sh.ID)
		return errShareMailFailed
	}
	if serr := s.Service.DB.SettleShareMail(settle, scope, sh.ID, "recalled", outcome); serr != nil {
		s.log.ErrorContext(ctx, "share mail recalled but not settled", "event", "share_mail_settle_failed", "share", sh.ID)
	}
	s.log.WarnContext(ctx, "share link not mailed; link recalled", "event", "share_mail_failed", "share", sh.ID, "outcome", outcome, "status", status)
	return errShareMailFailed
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
// is ignored. A recognized range must also pass the validator below.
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

func (s *Server) streamShare(w http.ResponseWriter, r *http.Request) {
	s.streamGuest(w, r, "share", s.Service.OpenShareStreamFrom)
}

type openGuestStream func(context.Context, string, string, string, string, string, *custody.ShareRange) (*custody.ShareStream, error)

// streamGuest keeps ticket handling and the HTTP response identical for
// shares and package members. Each opens through its own custody checks.
func (s *Server) streamGuest(w http.ResponseWriter, r *http.Request, kind string, open openGuestStream) {
	w.Header().Set("Cache-Control", "no-store")
	// Go routes HEAD to GET, then discards the body. Counting those writes
	// would record a successful download without sending a single byte.
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if !s.shareSlot(w) {
		return
	}
	defer func() { <-s.shareSlots }()
	secret := r.Header.Get(shareSecretHeader)
	if secret == "" {
		if c, err := r.Cookie(shareSecretCookie); err == nil {
			secret = c.Value
		}
	}
	tenant, partner, id := r.PathValue("tenant"), r.PathValue("partner"), r.PathValue(kind)
	var requested *custody.ShareRange
	if offset, ok := resumeOffset(r); ok {
		requested = &custody.ShareRange{Offset: offset}
		if tags := r.Header.Values("If-Range"); len(tags) != 0 {
			if len(tags) != 1 || len(tags[0]) != 66 || tags[0][0] != '"' || tags[0][65] != '"' {
				failure(w, store.ErrShareRange)
				return
			}
			requested.SHA256 = tags[0][1:65]
		}
	}
	stream, err := open(r.Context(), tenant, partner, id, secret, r.PathValue("retrieval"), requested)
	if err != nil {
		failure(w, err)
		return
	}
	etag := `"` + stream.File.SHA256 + `"`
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
	// Drop the link cookie as the bytes go out.
	base := "/v1/shared/" + tenant + "/" + partner + "/"
	if kind == "package" {
		base += "packages/"
	}
	http.SetCookie(w, &http.Cookie{Name: shareSecretCookie, Value: "", Path: base + id + "/", MaxAge: -1, HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode})
	status := 200
	if requested != nil && stream.File.Size > 0 {
		status = 206
		h.Set("Content-Range", "bytes "+formatSize(stream.Offset)+"-"+formatSize(stream.File.Size-1)+"/"+formatSize(stream.File.Size))
	}
	w.WriteHeader(status)
	// 256 KiB is the largest bounded read; each read rechecks authority.
	counter := &countingWriter{w: w}
	_, _ = io.CopyBuffer(counter, io.NewSectionReader(stream.Reader, stream.Offset, stream.File.Size-stream.Offset), make([]byte, 256<<10))
	if err = stream.Finish(counter.n); err != nil {
		s.log.Warn(kind+" retrieval outcome not recorded", kind+"_id", id, "retrieval_id", stream.Retrieval, "error", err.Error())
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
	case errors.Is(err, store.ErrShareNotReady):
		return 409, "share_not_ready", true
	case errors.Is(err, errShareMailUnavailable):
		return 409, "share_mail_unavailable", true
	case errors.Is(err, errShareMailRecipient):
		return 403, "share_mail_recipient_not_allowed", true
	case errors.Is(err, errShareMailFailed):
		return 502, "share_mail_failed", true
	}
	return 0, "", false
}

func sharedPath(path string) bool { return strings.HasPrefix(path, "/v1/shared/") }

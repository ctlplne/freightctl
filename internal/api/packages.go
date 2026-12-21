package api

import (
	"context"
	"errors"
	"io"
	"mime"
	"net/http"
	"time"

	"github.com/ctlplne/freightctl/internal/store"
)

// packageRoutes are the sender's and approver's routes, under ordinary
// credential or browser-session authority. packagedRoutes are the
// recipient's: like share links, the link secret is the only authority, so
// they sit under /v1/shared/ and ignore any session cookie.
var packageRoutes = []string{
	"POST /v1/tenants/{tenant}/partners/{partner}/packages",
	"GET /v1/tenants/{tenant}/partners/{partner}/packages",
	"GET /v1/tenants/{tenant}/partners/{partner}/packages/{package}",
	"POST /v1/tenants/{tenant}/partners/{partner}/packages/{package}/approve",
	"POST /v1/tenants/{tenant}/partners/{partner}/packages/{package}/reject",
	"POST /v1/tenants/{tenant}/partners/{partner}/packages/{package}/recall",
	"GET /v1/tenants/{tenant}/partners/{partner}/packages/approvers",
	"GET /v1/tenants/{tenant}/partners/{partner}/packages/approval-rule",
	"POST /v1/tenants/{tenant}/partners/{partner}/packages/approval-rule",
}

var packagedRoutes = []string{
	"POST /v1/shared/{tenant}/{partner}/packages/{package}/contents",
	"POST /v1/shared/{tenant}/{partner}/packages/{package}/retrievals",
	"GET /v1/shared/{tenant}/{partner}/packages/{package}/retrievals/{retrieval}",
}

type packageList struct {
	Packages []store.Package `json:"packages"`
	Limit    int             `json:"limit"`
	// MailDomains are the domains freightctl may email a package link to;
	// absent when this server does not email links.
	MailDomains []string `json:"mail_domains,omitempty"`
}

var (
	errPackageMailUnavailable = errors.New("this server does not email package links")
	errPackageMailRecipient   = errors.New("this server may not email a package link to that address")
	errPackageMailFailed      = errors.New("the package's email was not sent, so the package was recalled")
)

type packageContentsRequest struct {
	Secret   string `json:"secret"`
	Passcode string `json:"passcode"`
}

type packageRetrievalRequest struct {
	Secret   string `json:"secret"`
	Passcode string `json:"passcode"`
	Member   int    `json:"member"`
}

// PackageAdmission is what a recipient gets for a correct passcode and a
// member number: one download of that member is used, and Download is a
// 60-second, single-use ticket.
type PackageAdmission struct {
	RetrievalID   string                      `json:"retrieval_id"`
	Download      string                      `json:"download"`
	TicketSeconds int                         `json:"ticket_seconds"`
	Member        store.PackageContentsMember `json:"member"`
}

func (s *Server) packages(w http.ResponseWriter, r *http.Request) {
	scope, err := scope(r)
	if err != nil {
		failure(w, err)
		return
	}
	key := r.Header.Get("Idempotency-Key")
	var result any
	status := 200
	switch r.Pattern {
	case packageRoutes[6]:
		result, err = s.Service.DB.PackageApprovers(r.Context(), scope)
	case packageRoutes[7]:
		result, err = s.Service.DB.PackageApprovalPolicy(r.Context(), scope)
	case packageRoutes[8]:
		var in store.PackageApprovalPolicyInput
		if boundedControlInput(w, r, 1<<10, &in) != nil {
			err = store.ErrPackagePolicyInput
			break
		}
		result, err = s.Service.DB.SetPackageApprovalPolicy(r.Context(), scope, key, in)
	case packageRoutes[0]:
		var in store.PackageInput
		if boundedControlInput(w, r, 16<<10, &in) != nil {
			err = store.ErrPackageInput
			break
		}
		var issue *store.PackageIssue
		if in.MailTo == "" {
			issue, err = s.Service.DB.CreatePackage(r.Context(), scope, key, in)
		} else if s.linkMail == nil {
			err = errPackageMailUnavailable
		} else if !s.linkMail.Allowed(in.MailTo) {
			err = errPackageMailRecipient
		} else if issue, err = s.Service.DB.CreateMailedPackage(r.Context(), scope, key, in, s.linkMail.Domain()); err == nil && !issue.Replayed {
			err = s.mailPackage(r.Context(), scope, issue)
		}
		if err == nil {
			result = issue
			if !issue.Replayed {
				status = 201
			}
		}
	case packageRoutes[1]:
		var list []store.Package
		if list, err = s.Service.DB.Packages(r.Context(), scope); err == nil {
			answer := packageList{Packages: list, Limit: 100}
			if s.linkMail != nil {
				answer.MailDomains = s.linkMail.RecipientDomains
			}
			result = answer
		}
	case packageRoutes[2]:
		result, err = s.Service.DB.PackageStatus(r.Context(), scope, r.PathValue("package"))
	case packageRoutes[3], packageRoutes[4]:
		var in store.PackageDecision
		if boundedControlInput(w, r, 1<<10, &in) != nil {
			err = store.ErrPackageInput
			break
		}
		result, err = s.Service.DB.DecidePackage(r.Context(), scope, key, r.PathValue("package"), r.Pattern == packageRoutes[3], in)
	case packageRoutes[5]:
		if !noBrowserBody(w, r) {
			err = store.ErrPackageInput
		} else {
			result, err = s.Service.DB.RecallPackage(r.Context(), scope, key, r.PathValue("package"))
		}
	default:
		err = store.ErrPackageInput
	}
	if err != nil {
		failure(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	respond(w, status, result)
}

// packageContents shows the recipient this package's list after a correct
// passcode. It uses no download.
func (s *Server) packageContents(w http.ResponseWriter, r *http.Request) {
	if !s.shareSlot(w) {
		return
	}
	defer func() { <-s.shareSlots }()
	w.Header().Set("Cache-Control", "no-store")
	var in packageContentsRequest
	if boundedControlInput(w, r, 1<<10, &in) != nil {
		failure(w, store.ErrPackageInput)
		return
	}
	contents, _, _, err := s.Service.AdmitPackage(r.Context(), r.PathValue("tenant"), r.PathValue("partner"), r.PathValue("package"), in.Secret, in.Passcode, 0)
	if err != nil {
		failure(w, err)
		return
	}
	respond(w, 200, contents)
}

// admitPackageMember uses one download of one member. Like a share link, the
// secret also comes back as a short-lived HttpOnly cookie scoped to this one
// package's path, so the browser's native download can present it.
func (s *Server) admitPackageMember(w http.ResponseWriter, r *http.Request) {
	if !s.shareSlot(w) {
		return
	}
	defer func() { <-s.shareSlots }()
	w.Header().Set("Cache-Control", "no-store")
	var in packageRetrievalRequest
	if boundedControlInput(w, r, 1<<10, &in) != nil || in.Member < 1 {
		failure(w, store.ErrPackageInput)
		return
	}
	tenant, partner, id := r.PathValue("tenant"), r.PathValue("partner"), r.PathValue("package")
	_, member, retrieval, err := s.Service.AdmitPackage(r.Context(), tenant, partner, id, in.Secret, in.Passcode, in.Member)
	if err != nil {
		failure(w, err)
		return
	}
	base := "/v1/shared/" + tenant + "/" + partner + "/packages/" + id + "/"
	http.SetCookie(w, &http.Cookie{Name: shareSecretCookie, Value: in.Secret, Path: base, MaxAge: int(store.ShareTicket / time.Second), HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode})
	respond(w, 200, PackageAdmission{RetrievalID: retrieval, Download: base + "retrievals/" + retrieval, TicketSeconds: int(store.ShareTicket / time.Second), Member: *member})
}

// streamPackageMember spends the ticket and sends the member's verified
// revision. Like a share link's, a retrieval cut part way may continue with
// "Range: bytes=N-" from no later than the bytes already sent (206 Partial
// Content), within the limits of store.ResumePackageStream: the same
// download, not another one.
func (s *Server) streamPackageMember(w http.ResponseWriter, r *http.Request) {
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
	tenant, partner, id := r.PathValue("tenant"), r.PathValue("partner"), r.PathValue("package")
	offset, resume := resumeOffset(r)
	stream, err := s.Service.OpenPackageStreamFrom(r.Context(), tenant, partner, id, secret, r.PathValue("retrieval"), offset, resume)
	if err != nil {
		failure(w, err)
		return
	}
	// A member is one immutable revision, so its digest is a strong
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
	http.SetCookie(w, &http.Cookie{Name: shareSecretCookie, Value: "", Path: "/v1/shared/" + tenant + "/" + partner + "/packages/" + id + "/", MaxAge: -1, HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode})
	status := 200
	if resume && stream.File.Size > 0 {
		status = 206
		h.Set("Content-Range", "bytes "+formatSize(stream.Offset)+"-"+formatSize(stream.File.Size-1)+"/"+formatSize(stream.File.Size))
	}
	w.WriteHeader(status)
	counter := &countingWriter{w: w}
	_, _ = io.CopyBuffer(counter, io.NewSectionReader(stream.Reader, stream.Offset, stream.File.Size-stream.Offset), make([]byte, 256<<10))
	if err = stream.Finish(counter.n); err != nil {
		s.log.Warn("package retrieval outcome not recorded", "package_id", id, "retrieval_id", stream.Retrieval, "error", err.Error())
	}
}

// packageStatus names each package-only refusal; the rest are share-link
// refusals with the same meaning (expired, used up, recalled, locked, ticket).
// mailPackage emails a freshly proposed package's link through the configured
// relay and settles its attempt: sent on 250, or the package recalled first
// and the attempt recalled with the outcome on a refusal or no answer. The
// passcode never goes in the email.
func (s *Server) mailPackage(ctx context.Context, scope store.Scope, issue *store.PackageIssue) error {
	p := issue.Package
	to := p.Mail.Address
	status, err := s.linkMail.Send(ctx, to, func(now time.Time) []byte {
		return s.linkMail.PackageMessage(to, issue.MailNotification(), scope.Tenant, scope.Partner, issue.Secret, p, now)
	})
	settle, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
	defer cancel()
	if err == nil && status == 250 {
		if err = s.Service.DB.SettlePackageMail(settle, scope, p.ID, "sent", "250 accepted"); err != nil {
			s.log.ErrorContext(ctx, "package mail sent but not settled", "event", "package_mail_settle_failed", "package", p.ID)
			return err
		}
		issue.Package.Mail.State, issue.Package.Mail.Outcome = "sent", "250 accepted"
		s.log.InfoContext(ctx, "package link mailed", "event", "package_mail_sent", "package", p.ID)
		return nil
	}
	outcome := "relay_unavailable"
	if err == nil {
		outcome = "relay_refused"
	}
	if _, rerr := s.Service.DB.RecallPackage(settle, scope, "package-mail-recall:"+p.ID, p.ID); rerr != nil && !errors.Is(rerr, store.ErrShareRecalled) {
		s.log.ErrorContext(ctx, "package mail failed and the package was not recalled", "event", "package_mail_recall_failed", "package", p.ID)
		return errPackageMailFailed
	}
	if serr := s.Service.DB.SettlePackageMail(settle, scope, p.ID, "recalled", outcome); serr != nil {
		s.log.ErrorContext(ctx, "package mail recalled but not settled", "event", "package_mail_settle_failed", "package", p.ID)
	}
	s.log.WarnContext(ctx, "package link not mailed; package recalled", "event", "package_mail_failed", "package", p.ID, "outcome", outcome, "status", status)
	return errPackageMailFailed
}

func packageStatus(err error) (int, string, bool) {
	switch {
	case errors.Is(err, store.ErrPackageInput):
		return 400, "invalid_package_command", true
	case errors.Is(err, store.ErrPackageNotFound):
		return 404, "package_not_found", true
	case errors.Is(err, store.ErrPackagePending):
		return 409, "package_awaiting_approval", true
	case errors.Is(err, store.ErrPackageRejected):
		return 410, "package_rejected", true
	case errors.Is(err, store.ErrPackageDecided):
		return 409, "package_already_decided", true
	case errors.Is(err, store.ErrPackageManifest):
		return 409, "package_manifest_changed", true
	case errors.Is(err, store.ErrPackageReviewer):
		return 422, "package_reviewer_not_eligible", true
	case errors.Is(err, store.ErrPackageNotReady):
		return 409, "package_not_ready", true
	case errors.Is(err, store.ErrPackageSecondApprover):
		return 409, "package_second_approver_required", true
	case errors.Is(err, store.ErrPackageAwaitingOther):
		return 409, "package_awaiting_other_approver", true
	case errors.Is(err, store.ErrPackagePolicyChanged):
		return 409, "package_approval_rule_changed", true
	case errors.Is(err, store.ErrPackagePolicyInput):
		return 400, "invalid_package_approval_rule", true
	case errors.Is(err, errPackageMailUnavailable):
		return 409, "package_mail_unavailable", true
	case errors.Is(err, errPackageMailRecipient):
		return 403, "package_mail_recipient_not_allowed", true
	case errors.Is(err, errPackageMailFailed):
		return 502, "package_mail_failed", true
	}
	return 0, "", false
}

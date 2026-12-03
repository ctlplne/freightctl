package api

import (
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
}

var packagedRoutes = []string{
	"POST /v1/shared/{tenant}/{partner}/packages/{package}/contents",
	"POST /v1/shared/{tenant}/{partner}/packages/{package}/retrievals",
	"GET /v1/shared/{tenant}/{partner}/packages/{package}/retrievals/{retrieval}",
}

type packageList struct {
	Packages []store.Package `json:"packages"`
	Limit    int             `json:"limit"`
}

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
	case packageRoutes[0]:
		var in store.PackageInput
		if boundedControlInput(w, r, 16<<10, &in) != nil {
			err = store.ErrPackageInput
			break
		}
		var issue *store.PackageIssue
		if issue, err = s.Service.DB.CreatePackage(r.Context(), scope, key, in); err == nil {
			result = issue
			if !issue.Replayed {
				status = 201
			}
		}
	case packageRoutes[1]:
		var list []store.Package
		if list, err = s.Service.DB.Packages(r.Context(), scope); err == nil {
			result = packageList{Packages: list, Limit: 100}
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

// streamPackageMember spends the ticket and sends the member's whole
// verified revision. No Range: every attempt is a full, counted retrieval.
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
	stream, err := s.Service.OpenPackageStream(r.Context(), tenant, partner, id, secret, r.PathValue("retrieval"))
	if err != nil {
		failure(w, err)
		return
	}
	h := w.Header()
	h.Set("Content-Type", "application/octet-stream")
	h.Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": stream.Name}))
	h.Set("Content-Length", formatSize(stream.File.Size))
	h.Set("X-Content-SHA256", stream.File.SHA256)
	h.Set("X-File-Revision-ID", stream.File.ID)
	h.Set("Content-Security-Policy", "default-src 'none'; sandbox")
	h.Set("X-Content-Type-Options", "nosniff")
	http.SetCookie(w, &http.Cookie{Name: shareSecretCookie, Value: "", Path: "/v1/shared/" + tenant + "/" + partner + "/packages/" + id + "/", MaxAge: -1, HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode})
	w.WriteHeader(200)
	counter := &countingWriter{w: w}
	_, _ = io.CopyBuffer(counter, io.NewSectionReader(stream.Reader, 0, stream.File.Size), make([]byte, 256<<10))
	if err = stream.Finish(counter.n); err != nil {
		s.log.Warn("package retrieval outcome not recorded", "package_id", id, "retrieval_id", stream.Retrieval, "error", err.Error())
	}
}

// packageStatus names each package-only refusal; the rest are share-link
// refusals with the same meaning (expired, used up, recalled, locked, ticket).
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
	}
	return 0, "", false
}

package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/ctlplne/freightctl/internal/workflow"
)

// formRoutes are the form owner's routes, under ordinary credential or
// browser-session authority. formPublicRoutes are the submitter's: the form
// link secret is their only authority, so they sit under /v1/shared/ and
// ignore any session cookie. The secret resolves to the owner's live
// credential, so a form never outlives its owner's authority.
var formRoutes = []string{
	"GET /v1/tenants/{tenant}/partners/{partner}/forms",
	"POST /v1/tenants/{tenant}/partners/{partner}/forms",
	"GET /v1/tenants/{tenant}/partners/{partner}/forms/{form}",
	"POST /v1/tenants/{tenant}/partners/{partner}/forms/{form}/close",
	"GET /v1/tenants/{tenant}/partners/{partner}/forms/{form}/submissions",
	"GET /v1/tenants/{tenant}/partners/{partner}/forms/{form}/submissions/export",
	"POST /v1/tenants/{tenant}/partners/{partner}/forms/{form}/submissions/{submission}/start",
}

var formPublicRoutes = []string{
	"POST /v1/shared/{tenant}/{partner}/forms/{form}/view",
	"POST /v1/shared/{tenant}/{partner}/forms/{form}/submissions",
	"PUT /v1/shared/{tenant}/{partner}/forms/{form}/submissions/{submission}/file",
	"GET /v1/shared/{tenant}/{partner}/forms/{form}/submissions/{submission}/file",
	"PATCH /v1/shared/{tenant}/{partner}/forms/{form}/submissions/{submission}/file",
	"POST /v1/shared/{tenant}/{partner}/forms/{form}/submissions/{submission}/file/complete",
}

const formSecretHeader = "X-Freightctl-Form-Secret"

var (
	errFormMailUnavailable = errors.New("this server does not email form links")
	errFormMailRecipient   = errors.New("this server may not email a form link to that address")
	errFormMailFailed      = errors.New("the form's email was not sent, so the form was closed")
)

type formList struct {
	Forms []store.Form `json:"forms"`
	Limit int          `json:"limit"`
	// MailDomains are the domains freightctl may email a form link to;
	// absent when this server does not email links.
	MailDomains []string `json:"mail_domains,omitempty"`
}

// FormSubmissionPage is one page of a form's submissions in ordinal order.
// Ask again with after=next_after until it is zero.
type FormSubmissionPage struct {
	Form        store.Form         `json:"form"`
	Submissions []store.Submission `json:"submissions"`
	NextAfter   int                `json:"next_after"`
}

type formViewRequest struct {
	Secret string `json:"secret"`
}

type formSubmitRequest struct {
	Secret     string          `json:"secret"`
	Key        string          `json:"key"`
	Answers    json.RawMessage `json:"answers"`
	FileName   string          `json:"file_name"`
	FileSize   int64           `json:"file_size"`
	FileSHA256 string          `json:"file_sha256"`
	// Passcode is required by a form published with passcode_required.
	Passcode string `json:"passcode,omitempty"`
}

func (s *Server) forms(w http.ResponseWriter, r *http.Request) {
	scope, err := scope(r)
	if err != nil {
		failure(w, err)
		return
	}
	key := r.Header.Get("Idempotency-Key")
	var result any
	status := 200
	switch r.Pattern {
	case formRoutes[0]:
		var list []store.Form
		if list, err = s.Service.DB.Forms(r.Context(), scope); err == nil {
			answer := formList{Forms: list, Limit: 200}
			if s.linkMail != nil {
				answer.MailDomains = s.linkMail.RecipientDomains
			}
			result = answer
		}
	case formRoutes[1]:
		var in store.FormInput
		if boundedControlInput(w, r, 32<<10, &in) != nil {
			err = store.ErrFormInput
			break
		}
		// A form never promises a larger file than this server stores.
		if in.MaxBytes > s.Service.MaxFile {
			err = store.ErrFormMaxBytesOverServer
			break
		}
		var issue *store.FormIssue
		if in.MailTo == "" {
			issue, err = s.Service.DB.PublishForm(r.Context(), scope, key, in)
		} else if s.linkMail == nil {
			err = errFormMailUnavailable
		} else if !s.linkMail.Allowed(in.MailTo) {
			err = errFormMailRecipient
		} else if issue, err = s.Service.DB.PublishMailedForm(r.Context(), scope, key, in, s.linkMail.Domain()); err == nil && !issue.Replayed {
			err = s.mailForm(r.Context(), scope, issue)
		}
		if err == nil {
			result = issue
			if !issue.Replayed {
				status = 201
			}
		}
	case formRoutes[2]:
		result, err = s.Service.DB.FormStatus(r.Context(), scope, r.PathValue("form"))
	case formRoutes[3]:
		if !noBrowserBody(w, r) {
			err = store.ErrFormInput
		} else {
			result, err = s.Service.DB.CloseForm(r.Context(), scope, key, r.PathValue("form"))
		}
	case formRoutes[4]:
		after, limit, ok := formPage(r)
		if !ok {
			err = store.ErrFormInput
			break
		}
		var f *store.Form
		var list []store.Submission
		if f, list, err = s.Service.DB.FormSubmissions(r.Context(), scope, r.PathValue("form"), after, limit); err == nil {
			page := FormSubmissionPage{Form: *f, Submissions: list}
			if len(list) == limit {
				page.NextAfter = list[len(list)-1].Ordinal
			}
			result = page
		}
	case formRoutes[5]:
		s.exportFormSubmissions(w, r, scope)
		return
	case formRoutes[6]:
		if !noBrowserBody(w, r) {
			err = store.ErrFormInput
			break
		}
		service := &workflow.Service{Custody: s.Service, Processor: s.Checks}
		result, err = service.StartFormSubmission(r.Context(), scope, r.PathValue("form"), r.PathValue("submission"))
	default:
		err = store.ErrFormInput
	}
	if err != nil {
		failure(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	respond(w, status, result)
}

func formPage(r *http.Request) (after, limit int, ok bool) {
	q := r.URL.Query()
	for name := range q {
		if name != "after" && name != "limit" {
			return 0, 0, false
		}
	}
	after, limit = 0, 100
	var err error
	if v := q.Get("after"); v != "" {
		if after, err = strconv.Atoi(v); err != nil {
			return 0, 0, false
		}
	}
	if v := q.Get("limit"); v != "" {
		if limit, err = strconv.Atoi(v); err != nil {
			return 0, 0, false
		}
	}
	return after, limit, after >= 0 && limit >= 1 && limit <= 500
}

// exportFormSubmissions streams every submission as formula-safe CSV (see
// store.ExportFormSubmissions). Headers go out only once the first page
// read succeeds, so a refusal is still a JSON error.
func (s *Server) exportFormSubmissions(w http.ResponseWriter, r *http.Request, scope store.Scope) {
	if len(r.URL.Query()) != 0 {
		failure(w, store.ErrFormInput)
		return
	}
	started := false
	_, err := s.Service.DB.ExportFormSubmissions(r.Context(), scope, r.PathValue("form"), w, func(f *store.Form) {
		started = true
		h := w.Header()
		h.Set("Cache-Control", "no-store")
		h.Set("Content-Type", "text/csv; charset=utf-8")
		h.Set("Content-Disposition", `attachment; filename="form-`+f.ID+`-submissions.csv"`)
		h.Set("X-Content-Type-Options", "nosniff")
		w.WriteHeader(200)
	})
	if err != nil && !started {
		failure(w, err)
	} else if err != nil {
		s.log.Warn("form export cut short", "form_id", r.PathValue("form"), "error", err.Error())
	}
}

func (s *Server) viewForm(w http.ResponseWriter, r *http.Request) {
	if !smallTurn(w, r, s.guestTurns, "form_capacity_busy") {
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	var in formViewRequest
	if boundedControlInput(w, r, 1<<10, &in) != nil {
		failure(w, store.ErrFormInput)
		return
	}
	scope, err := s.Service.FormScope(r.Context(), r.PathValue("tenant"), r.PathValue("partner"), r.PathValue("form"), in.Secret)
	if err != nil {
		failure(w, err)
		return
	}
	form, err := s.Service.PublicForm(r.Context(), scope, r.PathValue("form"))
	if err != nil {
		failure(w, err)
		return
	}
	// The page shows the largest file this server will actually take.
	form.MaxBytes = min(form.MaxBytes, s.Service.MaxFile)
	respond(w, 200, form)
}

func (s *Server) submitForm(w http.ResponseWriter, r *http.Request) {
	if !smallTurn(w, r, s.guestTurns, "form_capacity_busy") {
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	var in formSubmitRequest
	if boundedControlInput(w, r, 32<<10, &in) != nil {
		failure(w, store.ErrFormInput)
		return
	}
	scope, err := s.Service.FormScope(r.Context(), r.PathValue("tenant"), r.PathValue("partner"), r.PathValue("form"), in.Secret)
	if err != nil {
		failure(w, err)
		return
	}
	receipt, err := s.Service.ReceiveFormSubmission(r.Context(), scope, r.PathValue("form"), in.Key,
		store.SubmissionInput{Answers: in.Answers, FileName: in.FileName, FileSize: in.FileSize, FileSHA256: in.FileSHA256, Passcode: in.Passcode})
	if err != nil {
		failure(w, err)
		return
	}
	status := 201
	if receipt.Replayed {
		status = 200
	}
	respond(w, status, receipt)
}

// uploadFormFile receives the exact declared bytes of one submission. The
// request must carry Content-Length equal to the declared size; the bytes
// must hash to the declared SHA-256. Then the form's approved workflow starts
// on them under the owner's authority. Retrying after a lost reply returns
// the same result without storing a second copy.
func (s *Server) uploadFormFile(w http.ResponseWriter, r *http.Request) {
	if !smallTurn(w, r, s.formTurns, "form_capacity_busy") {
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	scope, err := s.Service.FormScope(r.Context(), r.PathValue("tenant"), r.PathValue("partner"), r.PathValue("form"), r.Header.Get(formSecretHeader))
	if err != nil {
		failure(w, err)
		return
	}
	if r.ContentLength < 0 || r.ContentLength > store.FormMaxBytes {
		failure(w, store.ErrFormFile)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, r.ContentLength+1)
	service := &workflow.Service{Custody: s.Service, Processor: s.Checks}
	result, err := service.CompleteFormSubmission(r.Context(), scope, r.PathValue("form"), r.PathValue("submission"), r.ContentLength, r.Body)
	if err != nil {
		failure(w, err)
		return
	}
	respond(w, 200, result)
}

// submissionFile is a submission's file sent in pieces: where to go on, one
// more piece, and the end. As with the whole file, the form link's secret and
// the submission's ID together are the sender's authority.
func (s *Server) submissionFile(w http.ResponseWriter, r *http.Request) {
	if !smallTurn(w, r, s.formTurns, "form_capacity_busy") {
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	scope, err := s.Service.FormScope(r.Context(), r.PathValue("tenant"), r.PathValue("partner"), r.PathValue("form"), r.Header.Get(formSecretHeader))
	if err != nil {
		failure(w, err)
		return
	}
	form, submission := r.PathValue("form"), r.PathValue("submission")
	var progress *custody.SubmissionUpload
	switch r.Pattern {
	case formPublicRoutes[3]:
		progress, err = s.Service.SubmissionProgress(r.Context(), scope, form, submission)
	case formPublicRoutes[4]:
		progress, err = s.submissionPiece(w, r, scope, form, submission)
		if err == nil && progress == nil {
			return // answered already
		}
	case formPublicRoutes[5]:
		if !noBrowserBody(w, r) {
			failure(w, store.ErrFormInput)
			return
		}
		if err = s.long(r.Context()); err == nil {
			var result *workflow.FormSubmissionResult
			service := &workflow.Service{Custody: s.Service, Processor: s.Checks}
			if result, err = service.CompleteFormUpload(r.Context(), scope, form, submission); err == nil {
				respond(w, 200, result)
				return
			}
		}
	}
	if err != nil {
		failure(w, err)
		return
	}
	w.Header().Set("Upload-Offset", strconv.FormatInt(progress.Offset, 10))
	respond(w, 200, progress)
}

// submissionPiece takes one piece. Its place is checked before a byte of it
// is read, and it is received with no lock held, as an account's pieces are.
func (s *Server) submissionPiece(w http.ResponseWriter, r *http.Request, scope store.Scope, form, submission string) (*custody.SubmissionUpload, error) {
	offset, ok := headerInt(r, "Upload-Offset")
	if !ok || r.ContentLength < 1 || r.ContentLength > custody.MaxUploadChunk {
		return nil, store.ErrFormFile
	}
	// The lanes are the submission's own. The form's owner has theirs, and one
	// sender cannot take another's.
	release, ok := s.takeLane("submission|" + submission)
	if !ok {
		w.Header().Set("Retry-After", "1")
		fail(w, http.StatusServiceUnavailable, "upload_lanes_busy")
		return nil, nil
	}
	defer release()
	progress, err := s.Service.SubmissionProgress(r.Context(), scope, form, submission)
	if err != nil || progress.State != "received" {
		return progress, err
	}
	if offset > progress.Offset {
		return nil, store.ErrRevision
	}
	if offset+r.ContentLength > progress.FileSize || r.ContentLength < progress.MinPiece && offset+r.ContentLength != progress.FileSize {
		return nil, store.ErrFormFile
	}
	body := &sentBody{Reader: http.MaxBytesReader(w, r.Body, r.ContentLength)}
	piece, err := s.Service.ReceivePiece(r.Context(), scope, r.ContentLength, body)
	defer piece.Discard()
	if body.err != nil || err == nil && piece.Size != r.ContentLength {
		return nil, store.ErrFormFile
	}
	if err != nil {
		return nil, err
	}
	if piece.SHA256 != r.Header.Get("X-Content-SHA256") {
		return nil, custody.ErrIntegrity
	}
	return s.Service.AppendSubmission(r.Context(), scope, form, submission, offset, piece)
}

// mailForm emails a freshly published form's link through the configured
// relay and settles the attempt. Only the relay's 250 opens the form; a
// refusal, or no answer, closes the form first and then settles, so a link
// that may never have arrived cannot be used later.
func (s *Server) mailForm(ctx context.Context, scope store.Scope, issue *store.FormIssue) error {
	f := issue.Form
	to := f.Mail.Address
	status, err := s.linkMail.Send(ctx, to, func(now time.Time) []byte {
		return s.linkMail.FormMessage(to, issue.MailNotification(), scope.Tenant, scope.Partner, issue.Secret, f, now)
	})
	settle, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
	defer cancel()
	if err == nil && status == 250 {
		if err = s.Service.DB.SettleFormMail(settle, scope, f.ID, "sent", "250 accepted"); err != nil {
			s.log.ErrorContext(ctx, "form mail sent but not settled", "event", "form_mail_settle_failed", "form", f.ID)
			return err
		}
		issue.Form.Mail.State, issue.Form.Mail.Outcome = "sent", "250 accepted"
		s.log.InfoContext(ctx, "form link mailed", "event", "form_mail_sent", "form", f.ID)
		return nil
	}
	outcome := "relay_unavailable"
	if err == nil {
		outcome = "relay_refused"
	}
	if _, cerr := s.Service.DB.CloseForm(settle, scope, "form-mail-close:"+f.ID, f.ID); cerr != nil && !errors.Is(cerr, store.ErrFormClosed) {
		s.log.ErrorContext(ctx, "form mail failed and the form was not closed", "event", "form_mail_close_failed", "form", f.ID)
		return errFormMailFailed
	}
	if serr := s.Service.DB.SettleFormMail(settle, scope, f.ID, "recalled", outcome); serr != nil {
		s.log.ErrorContext(ctx, "form closed but its mail not settled", "event", "form_mail_settle_failed", "form", f.ID)
	}
	s.log.WarnContext(ctx, "form link not mailed; form closed", "event", "form_mail_failed", "form", f.ID, "outcome", outcome, "status", status)
	return errFormMailFailed
}

// formStatus names each form refusal so the owner or submitter knows the
// next step.
func formStatus(err error) (int, string, bool) {
	switch {
	case errors.Is(err, store.ErrFormInput):
		return 400, "invalid_form_command", true
	case errors.Is(err, store.ErrFormNotFound):
		return 404, "form_not_found", true
	case errors.Is(err, store.ErrFormClosed):
		return 410, "form_closed", true
	case errors.Is(err, store.ErrFormPasscode):
		return 401, "form_passcode_rejected", true
	case errors.Is(err, store.ErrFormLocked):
		return 429, "form_locked", true
	case errors.Is(err, store.ErrFormFull):
		return 410, "form_full", true
	case errors.Is(err, store.ErrFormAnswers):
		return 400, "form_answers_invalid", true
	case errors.Is(err, store.ErrFormFile):
		return 400, "form_file_invalid", true
	case errors.Is(err, store.ErrFormMaxBytesOverServer):
		return 400, "form_max_bytes_over_server_limit", true
	case errors.Is(err, store.ErrFormFileTooLarge):
		return 413, "form_file_too_large", true
	case errors.Is(err, store.ErrFormWorkflow):
		return 409, "form_workflow_not_approved", true
	case errors.Is(err, store.ErrSubmissionNotFound):
		return 404, "form_submission_not_found", true
	case errors.Is(err, store.ErrSubmissionState):
		return 409, "form_submission_state", true
	case errors.Is(err, store.ErrSubmissionHeld):
		return 409, "form_submission_held", true
	case errors.Is(err, store.ErrSubmissionConflict):
		return 409, "form_submission_conflict", true
	case errors.Is(err, store.ErrFormUnavailable):
		return 410, "form_unavailable", true
	case errors.Is(err, store.ErrFormNotReady):
		return 409, "form_not_ready", true
	case errors.Is(err, errFormMailUnavailable):
		return 409, "form_mail_unavailable", true
	case errors.Is(err, errFormMailRecipient):
		return 403, "form_mail_recipient_not_allowed", true
	case errors.Is(err, errFormMailFailed):
		return 502, "form_mail_failed", true
	}
	return 0, "", false
}

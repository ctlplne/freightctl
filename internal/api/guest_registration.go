package api

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/ctlplne/freightctl/internal/store"
)

// Self-service guest sign-up. The inviter's and account manager's routes run
// under ordinary credential or browser-session authority. The public routes
// sit under /v1/shared/ and ignore any session cookie: a form's link secret
// is the only authority to see it and ask for access, and a request's claim
// is the only authority to see what happened to it. An approved claim then
// redeems through the ordinary invitation route with the passcode the
// inviter sent separately.
var (
	errRegistrationMailUnavailable = errors.New("this server does not email sign-up passcodes")
	errRegistrationMailFailed      = errors.New("the approval's email was not sent, so its new guest was closed")
)

var guestRegistrationRoutes = []string{
	"GET /v1/tenants/{tenant}/partners/{partner}/guest-registrations",
	"POST /v1/tenants/{tenant}/partners/{partner}/guest-registration-forms",
	"POST /v1/tenants/{tenant}/partners/{partner}/guest-registration-forms/{form}/close",
	"POST /v1/tenants/{tenant}/partners/{partner}/guest-registration-requests/{request}/approve",
	"POST /v1/tenants/{tenant}/partners/{partner}/guest-registration-requests/{request}/decline",
}

var guestRegistrationPublicRoutes = []string{
	"POST /v1/shared/{tenant}/{partner}/registration-forms/{form}/view",
	"POST /v1/shared/{tenant}/{partner}/registration-forms/{form}/requests",
	"POST /v1/shared/{tenant}/{partner}/registration-requests/{request}/status",
}

type registrationViewRequest struct {
	Secret string `json:"secret"`
}

type registrationSubmitRequest struct {
	Secret       string `json:"secret"`
	Key          string `json:"key"`
	Name         string `json:"name"`
	Email        string `json:"email"`
	Organization string `json:"organization"`
	Message      string `json:"message"`
	// ProofWindow and ProofNonce are the sign-up proof of work
	// (signup_proof.go), checked before any database work.
	ProofWindow int64  `json:"proof_window"`
	ProofNonce  string `json:"proof_nonce"`
}

type registrationStatusRequest struct {
	Claim string `json:"claim"`
}

// GuestRegistrationClaim is the person's receipt for asking. The claim is
// shown once: keep it, because with the passcode the inviter sends after
// approving, it becomes the invitation that issues their credential.
type GuestRegistrationClaim struct {
	store.GuestRegistrationReceipt
	Claim string `json:"claim,omitempty"`
}

func (s *Server) guestRegistrations(w http.ResponseWriter, r *http.Request) {
	scope, err := scope(r)
	if err != nil {
		failure(w, err)
		return
	}
	key := r.Header.Get("Idempotency-Key")
	var result any
	status := 200
	switch r.Pattern {
	case guestRegistrationRoutes[0]:
		result, err = s.Service.DB.GuestRegistrations(r.Context(), scope)
	case guestRegistrationRoutes[1]:
		var in store.GuestRegistrationFormInput
		if boundedControlInput(w, r, 4<<10, &in) != nil {
			err = store.ErrRegistrationInput
			break
		}
		var issue *store.GuestRegistrationFormIssue
		if issue, err = s.Service.DB.PublishGuestRegistrationForm(r.Context(), scope, key, in); err == nil {
			result = issue
			if !issue.Replayed {
				status = 201
			}
		}
	case guestRegistrationRoutes[2]:
		if !noBrowserBody(w, r) {
			err = store.ErrRegistrationInput
		} else {
			result, err = s.Service.DB.CloseGuestRegistrationForm(r.Context(), scope, key, r.PathValue("form"))
		}
	case guestRegistrationRoutes[3]:
		var in store.GuestRegistrationApproveInput
		if boundedControlInput(w, r, 1<<10, &in) != nil {
			err = store.ErrRegistrationInput
			break
		}
		var approval *store.GuestRegistrationApproval
		if !in.MailPasscode {
			approval, err = s.Service.DB.ApproveGuestRegistration(r.Context(), scope, key, r.PathValue("request"), in)
		} else if s.linkMail == nil {
			err = errRegistrationMailUnavailable
		} else if approval, err = s.Service.DB.ApproveMailedGuestRegistration(r.Context(), scope, key, r.PathValue("request"), in, s.linkMail.Domain(), s.linkMail.Allowed); err == nil && !approval.Replayed {
			err = s.mailRegistration(r.Context(), scope, approval)
		}
		if err == nil {
			result = approval
			if !approval.Replayed {
				status = 201
			}
		}
	case guestRegistrationRoutes[4]:
		if !noBrowserBody(w, r) {
			err = store.ErrRegistrationInput
		} else {
			result, err = s.Service.DB.DeclineGuestRegistration(r.Context(), scope, key, r.PathValue("request"))
		}
	default:
		err = store.ErrRegistrationInput
	}
	if err != nil {
		failure(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	respond(w, status, result)
}

// viewGuestRegistration shows an open form to whoever holds its link. It
// shares the bounded slots of share-link requests.
func (s *Server) viewGuestRegistration(w http.ResponseWriter, r *http.Request) {
	if !s.shareSlot(w) {
		return
	}
	defer func() { <-s.shareSlots }()
	w.Header().Set("Cache-Control", "no-store")
	var in registrationViewRequest
	if boundedControlInput(w, r, 1<<10, &in) != nil {
		failure(w, store.ErrRegistrationInput)
		return
	}
	scope, err := s.Service.GuestRegistrationScope(r.Context(), r.PathValue("tenant"), r.PathValue("partner"), r.PathValue("form"), in.Secret)
	if err != nil {
		failure(w, err)
		return
	}
	form, err := s.Service.PublicGuestRegistrationForm(r.Context(), scope, r.PathValue("form"))
	if err != nil {
		failure(w, err)
		return
	}
	respond(w, 200, form)
}

// submitGuestRegistration records one request for access and returns its
// claim once. Asking grants nothing.
func (s *Server) submitGuestRegistration(w http.ResponseWriter, r *http.Request) {
	if !s.shareSlot(w) {
		return
	}
	defer func() { <-s.shareSlots }()
	w.Header().Set("Cache-Control", "no-store")
	var in registrationSubmitRequest
	if boundedControlInput(w, r, 8<<10, &in) != nil {
		failure(w, store.ErrRegistrationInput)
		return
	}
	strength := signupProofStrength(time.Now(), r.PathValue("form"), in)
	if strength < 0 {
		fail(w, 400, "registration_proof_invalid")
		return
	}
	scope, err := s.Service.GuestRegistrationScope(r.Context(), r.PathValue("tenant"), r.PathValue("partner"), r.PathValue("form"), in.Secret)
	if err != nil {
		failure(w, err)
		return
	}
	receipt, claim, err := s.Service.SubmitGuestRegistration(r.Context(), scope, r.PathValue("form"), in.Key,
		store.GuestRegistrationInput{Name: in.Name, Email: in.Email, Organization: in.Organization, Message: in.Message}, strength)
	if err != nil {
		failure(w, err)
		return
	}
	if receipt.Replayed {
		respond(w, 200, GuestRegistrationClaim{GuestRegistrationReceipt: *receipt})
		return
	}
	defer claim.Close()
	respond(w, 201, GuestRegistrationClaim{GuestRegistrationReceipt: *receipt, Claim: string(claim.Bytes)})
}

// guestRegistrationStatus tells a claim's holder whether their request is
// still waiting, was declined or expired, or was approved; once approved it
// names the invitation the claim now opens.
func (s *Server) guestRegistrationStatus(w http.ResponseWriter, r *http.Request) {
	if !s.shareSlot(w) {
		return
	}
	defer func() { <-s.shareSlots }()
	w.Header().Set("Cache-Control", "no-store")
	var in registrationStatusRequest
	if boundedControlInput(w, r, 1<<10, &in) != nil {
		failure(w, store.ErrRegistrationInput)
		return
	}
	result, err := s.Service.GuestRegistrationStatus(r.Context(), r.PathValue("tenant"), r.PathValue("partner"), r.PathValue("request"), in.Claim)
	if err != nil {
		failure(w, err)
		return
	}
	respond(w, 200, result)
}

// mailRegistration emails an approval's passcode to the address the person
// gave and settles the attempt: sent on 250 (the invitation can then be
// redeemed with the claim they kept), or recalled on a refusal or no answer,
// after revoking the new guest so its delegation slot frees; the person asks
// again, or the inviter invites them directly. The link never goes in the
// email: the person already holds it.
func (s *Server) mailRegistration(ctx context.Context, scope store.Scope, a *store.GuestRegistrationApproval) error {
	inv := a.Invitation
	to := inv.Mail.Address
	status, err := s.linkMail.Send(ctx, to, func(now time.Time) []byte {
		return s.linkMail.RegistrationMessage(to, a.MailNotification(), *a, now)
	})
	settle, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
	defer cancel()
	if err == nil && status == 250 {
		if err = s.Service.DB.SettleGuestInvitationMail(settle, scope, a.Guest.ID, inv.ID, "sent", "250 accepted"); err != nil {
			s.log.ErrorContext(ctx, "approval mail sent but not settled", "event", "registration_mail_settle_failed", "invitation", inv.ID)
			return err
		}
		a.Invitation.Mail.State, a.Invitation.Mail.Outcome = "sent", "250 accepted"
		for k := range a.Guest.Invitations {
			if a.Guest.Invitations[k].ID == inv.ID {
				a.Guest.Invitations[k].Mail = a.Invitation.Mail
			}
		}
		s.log.InfoContext(ctx, "sign-up passcode mailed", "event", "registration_mail_sent", "request", a.Request.ID)
		return nil
	}
	outcome := "relay_unavailable"
	if err == nil {
		outcome = "relay_refused"
	}
	if _, rerr := s.Service.DB.RevokeGuest(settle, scope, "registration-mail-revoke:"+a.Guest.ID, a.Guest.ID); rerr != nil {
		s.log.ErrorContext(ctx, "approval mail failed and the new guest was not revoked", "event", "registration_mail_revoke_failed", "guest", a.Guest.ID)
	}
	if serr := s.Service.DB.SettleGuestInvitationMail(settle, scope, a.Guest.ID, inv.ID, "recalled", outcome); serr != nil {
		s.log.ErrorContext(ctx, "approval mail failed and was not withdrawn", "event", "registration_mail_settle_failed", "invitation", inv.ID)
	}
	s.log.WarnContext(ctx, "sign-up passcode not mailed; new guest closed", "event", "registration_mail_failed", "request", a.Request.ID, "outcome", outcome, "status", status)
	return errRegistrationMailFailed
}

// registrationStatus names each sign-up refusal.
func registrationStatus(err error) (int, string, bool) {
	switch {
	case errors.Is(err, store.ErrRegistrationInput):
		return 400, "invalid_registration", true
	case errors.Is(err, store.ErrRegistrationFormNotFound):
		return 404, "registration_form_not_found", true
	case errors.Is(err, store.ErrRegistrationFormClosed):
		return 410, "registration_form_closed", true
	case errors.Is(err, store.ErrRegistrationFormFull):
		return 410, "registration_form_full", true
	case errors.Is(err, store.ErrRegistrationUnavailable):
		return 410, "registration_form_unavailable", true
	case errors.Is(err, store.ErrRegistrationFormLimit):
		return 429, "registration_form_limit", true
	case errors.Is(err, store.ErrRegistrationProofWeak):
		// The form asks for more work under load: read it again (its
		// proof_bits) and solve the proof once more.
		return 400, "registration_proof_too_weak", true
	case errors.Is(err, store.ErrRegistrationNotFound):
		return 404, "registration_request_not_found", true
	case errors.Is(err, store.ErrRegistrationDecided):
		return 409, "registration_request_decided", true
	case errors.Is(err, store.ErrRegistrationExpired):
		return 410, "registration_request_expired", true
	case errors.Is(err, store.ErrRegistrationNotInviter):
		return 403, "registration_not_inviter", true
	case errors.Is(err, store.ErrRegistrationMailRecipient):
		return 403, "registration_mail_recipient_not_allowed", true
	case errors.Is(err, errRegistrationMailUnavailable):
		return 409, "registration_mail_unavailable", true
	case errors.Is(err, errRegistrationMailFailed):
		return 502, "registration_mail_failed", true
	}
	return 0, "", false
}

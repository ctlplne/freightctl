package api

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/ctlplne/freightctl/internal/store"
)

var (
	errInvitationMailUnavailable = errors.New("this server does not email invitations")
	errInvitationMailRecipient   = errors.New("this server may not email an invitation to that address")
	errInvitationMailFailed      = errors.New("the invitation's email was not sent, so the invitation was withdrawn")
)

// guestRoutes are the inviter's and account manager's routes under ordinary
// credential or browser-session authority. The invitation route is the
// guest's: the link secret and passcode are its only authority, so it sits
// under /v1/shared/ and ignores any session cookie.
var guestRoutes = []string{
	"GET /v1/tenants/{tenant}/partners/{partner}/guests",
	"POST /v1/tenants/{tenant}/partners/{partner}/guests",
	"GET /v1/tenants/{tenant}/partners/{partner}/guests/{guest}",
	"POST /v1/tenants/{tenant}/partners/{partner}/guests/{guest}/recover",
	"POST /v1/tenants/{tenant}/partners/{partner}/guests/{guest}/revoke",
	"GET /v1/tenants/{tenant}/partners/{partner}/guest-delegations",
	"POST /v1/tenants/{tenant}/partners/{partner}/guest-delegations",
	"POST /v1/tenants/{tenant}/partners/{partner}/guest-delegations/{inviter}/withdraw",
	"POST /v1/tenants/{tenant}/partners/{partner}/guests/{guest}/reinvite",
}

var invitationRoutes = []string{
	"POST /v1/shared/{tenant}/{partner}/invitations/{invitation}/redeem",
}

type guestDelegationList struct {
	Delegations []store.GuestDelegation `json:"delegations"`
	Limit       int                     `json:"limit"`
}

type invitationRequest struct {
	Secret   string `json:"secret"`
	Passcode string `json:"passcode"`
}

// GuestCredential is the guest's own new credential, shown once. Save it as
// a private file and sign in with it like any account credential.
type GuestCredential struct {
	store.GuestRedemption
	Credential string `json:"credential"`
}

func (s *Server) guests(w http.ResponseWriter, r *http.Request) {
	scope, err := scope(r)
	if err != nil {
		failure(w, err)
		return
	}
	key := r.Header.Get("Idempotency-Key")
	var result any
	status := 200
	switch r.Pattern {
	case guestRoutes[0]:
		var overview *store.GuestOverview
		if overview, err = s.Service.DB.Guests(r.Context(), scope); err == nil {
			if s.linkMail != nil {
				overview.MailDomains = s.linkMail.RecipientDomains
			}
			result = overview
		}
	case guestRoutes[1]:
		var in store.GuestInput
		if boundedControlInput(w, r, 4<<10, &in) != nil {
			err = store.ErrGuestInput
			break
		}
		var issue *store.GuestIssue
		if in.MailTo == "" {
			issue, err = s.Service.DB.InviteGuest(r.Context(), scope, key, in)
		} else if err = s.invitationMailAllowed(in.MailTo); err == nil {
			if issue, err = s.Service.DB.InviteMailedGuest(r.Context(), scope, key, in, s.linkMail.Domain()); err == nil && !issue.Replayed {
				err = s.mailInvitation(r.Context(), scope, issue, true)
			}
		}
		if err == nil {
			result = issue
			if !issue.Replayed {
				status = 201
			}
		}
	case guestRoutes[2]:
		result, err = s.Service.DB.GuestStatus(r.Context(), scope, r.PathValue("guest"))
	case guestRoutes[3]:
		var in store.GuestRecoverInput
		if boundedControlInput(w, r, 1<<10, &in) != nil {
			err = store.ErrGuestInput
			break
		}
		var issue *store.GuestIssue
		if in.MailTo == "" {
			issue, err = s.Service.DB.RecoverGuest(r.Context(), scope, key, r.PathValue("guest"), in)
		} else if err = s.invitationMailAllowed(in.MailTo); err == nil {
			if issue, err = s.Service.DB.RecoverMailedGuest(r.Context(), scope, key, r.PathValue("guest"), in, s.linkMail.Domain()); err == nil && !issue.Replayed {
				err = s.mailInvitation(r.Context(), scope, issue, false)
			}
		}
		if err == nil {
			result = issue
			if !issue.Replayed {
				status = 201
			}
		}
	case guestRoutes[4]:
		if !noBrowserBody(w, r) {
			err = store.ErrGuestInput
		} else {
			result, err = s.Service.DB.RevokeGuest(r.Context(), scope, key, r.PathValue("guest"))
		}
	case guestRoutes[5]:
		var list []store.GuestDelegation
		if list, err = s.Service.DB.GuestDelegations(r.Context(), scope); err == nil {
			result = guestDelegationList{Delegations: list, Limit: 200}
		}
	case guestRoutes[6]:
		var in store.GuestDelegationInput
		if boundedControlInput(w, r, 4<<10, &in) != nil {
			err = store.ErrGuestInput
			break
		}
		result, err = s.Service.DB.SetGuestDelegation(r.Context(), scope, key, in)
	case guestRoutes[7]:
		if !noBrowserBody(w, r) {
			err = store.ErrGuestInput
		} else {
			result, err = s.Service.DB.WithdrawGuestDelegation(r.Context(), scope, key, r.PathValue("inviter"))
		}
	case guestRoutes[8]:
		var in store.GuestRecoverInput
		if boundedControlInput(w, r, 1<<10, &in) != nil {
			err = store.ErrGuestInput
			break
		}
		var issue *store.GuestIssue
		if in.MailTo == "" {
			issue, err = s.Service.DB.ReinviteGuest(r.Context(), scope, key, r.PathValue("guest"), in)
		} else if err = s.invitationMailAllowed(in.MailTo); err == nil {
			if issue, err = s.Service.DB.ReinviteMailedGuest(r.Context(), scope, key, r.PathValue("guest"), in, s.linkMail.Domain()); err == nil && !issue.Replayed {
				err = s.mailInvitation(r.Context(), scope, issue, false)
			}
		}
		if err == nil {
			result = issue
			if !issue.Replayed {
				status = 201
			}
		}
	default:
		err = store.ErrGuestInput
	}
	if err != nil {
		failure(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	respond(w, status, result)
}

// redeemInvitation turns a correct invitation link and passcode into the
// guest's credential. It shares the bounded slots of share-link requests.
func (s *Server) redeemInvitation(w http.ResponseWriter, r *http.Request) {
	if !s.shareSlot(w) {
		return
	}
	defer func() { <-s.shareSlots }()
	w.Header().Set("Cache-Control", "no-store")
	var in invitationRequest
	if boundedControlInput(w, r, 1<<10, &in) != nil {
		failure(w, store.ErrGuestInput)
		return
	}
	redemption, credential, err := s.Service.RedeemGuestInvitation(r.Context(), r.PathValue("tenant"), r.PathValue("partner"), r.PathValue("invitation"), in.Secret, in.Passcode)
	if err != nil {
		failure(w, err)
		return
	}
	defer credential.Close()
	respond(w, 201, GuestCredential{GuestRedemption: *redemption, Credential: string(credential.Bytes)})
}

// guestStatus names each guest-only refusal.
func (s *Server) invitationMailAllowed(to string) error {
	if s.linkMail == nil {
		return errInvitationMailUnavailable
	}
	if !s.linkMail.Allowed(to) {
		return errInvitationMailRecipient
	}
	return nil
}

// mailInvitation emails a freshly issued invitation through the configured
// relay and settles its attempt: sent on 250 (the invitation can then be
// redeemed), or recalled, which withdraws the invitation in the same
// transaction, on a refusal or no answer. A new guest whose first invitation
// failed is revoked as well, so the inviter simply invites again; a guest
// whose recovery failed keeps the current credential and Recover sends a new
// one. The passcode never goes in the email.
func (s *Server) mailInvitation(ctx context.Context, scope store.Scope, issue *store.GuestIssue, newGuest bool) error {
	inv := issue.Invitation
	to := inv.Mail.Address
	status, err := s.linkMail.Send(ctx, to, func(now time.Time) []byte {
		return s.linkMail.InvitationMessage(to, issue.MailNotification(), scope.Tenant, scope.Partner, issue.Secret, inv, now)
	})
	settle, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
	defer cancel()
	if err == nil && status == 250 {
		if err = s.Service.DB.SettleGuestInvitationMail(settle, scope, issue.Guest.ID, inv.ID, "sent", "250 accepted"); err != nil {
			s.log.ErrorContext(ctx, "invitation mail sent but not settled", "event", "invitation_mail_settle_failed", "invitation", inv.ID)
			return err
		}
		issue.Invitation.Mail.State, issue.Invitation.Mail.Outcome = "sent", "250 accepted"
		for k := range issue.Guest.Invitations {
			if issue.Guest.Invitations[k].ID == inv.ID {
				issue.Guest.Invitations[k].Mail = issue.Invitation.Mail
			}
		}
		s.log.InfoContext(ctx, "guest invitation mailed", "event", "invitation_mail_sent", "invitation", inv.ID)
		return nil
	}
	outcome := "relay_unavailable"
	if err == nil {
		outcome = "relay_refused"
	}
	if newGuest {
		if _, rerr := s.Service.DB.RevokeGuest(settle, scope, "invitation-mail-revoke:"+issue.Guest.ID, issue.Guest.ID); rerr != nil {
			s.log.ErrorContext(ctx, "invitation mail failed and the new guest was not revoked", "event", "invitation_mail_revoke_failed", "guest", issue.Guest.ID)
		}
	}
	if serr := s.Service.DB.SettleGuestInvitationMail(settle, scope, issue.Guest.ID, inv.ID, "recalled", outcome); serr != nil {
		s.log.ErrorContext(ctx, "invitation mail failed and was not withdrawn", "event", "invitation_mail_settle_failed", "invitation", inv.ID)
	}
	s.log.WarnContext(ctx, "guest invitation not mailed; invitation withdrawn", "event", "invitation_mail_failed", "invitation", inv.ID, "outcome", outcome, "status", status)
	return errInvitationMailFailed
}

func guestStatus(err error) (int, string, bool) {
	switch {
	case errors.Is(err, store.ErrGuestInput):
		return 400, "invalid_guest_command", true
	case errors.Is(err, store.ErrGuestNotFound):
		return 404, "guest_not_found", true
	case errors.Is(err, store.ErrGuestDelegation):
		return 403, "guest_not_delegated", true
	case errors.Is(err, store.ErrGuestLimit):
		return 429, "guest_limit", true
	case errors.Is(err, store.ErrGuestClosed):
		return 409, "guest_closed", true
	case errors.Is(err, store.ErrInvitationNotFound):
		return 404, "invitation_not_found", true
	case errors.Is(err, store.ErrInvitationPasscode):
		return 401, "invitation_passcode_rejected", true
	case errors.Is(err, store.ErrInvitationExpired):
		return 410, "invitation_expired", true
	case errors.Is(err, store.ErrInvitationUsed):
		return 410, "invitation_used", true
	case errors.Is(err, store.ErrInvitationLocked):
		return 410, "invitation_locked", true
	case errors.Is(err, store.ErrInvitationInviter):
		return 410, "invitation_unavailable", true
	case errors.Is(err, store.ErrInvitationNotReady):
		return 409, "invitation_not_ready", true
	case errors.Is(err, errInvitationMailUnavailable):
		return 409, "invitation_mail_unavailable", true
	case errors.Is(err, errInvitationMailRecipient):
		return 403, "invitation_mail_recipient_not_allowed", true
	case errors.Is(err, errInvitationMailFailed):
		return 502, "invitation_mail_failed", true
	}
	return 0, "", false
}

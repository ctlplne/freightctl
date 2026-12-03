package api

import (
	"errors"
	"net/http"

	"github.com/ctlplne/freightctl/internal/store"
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
		result, err = s.Service.DB.Guests(r.Context(), scope)
	case guestRoutes[1]:
		var in store.GuestInput
		if boundedControlInput(w, r, 4<<10, &in) != nil {
			err = store.ErrGuestInput
			break
		}
		var issue *store.GuestIssue
		if issue, err = s.Service.DB.InviteGuest(r.Context(), scope, key, in); err == nil {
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
		if issue, err = s.Service.DB.RecoverGuest(r.Context(), scope, key, r.PathValue("guest"), in); err == nil {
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
	}
	return 0, "", false
}

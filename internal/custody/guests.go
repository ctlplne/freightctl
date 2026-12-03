package custody

import (
	"context"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
)

// RedeemGuestInvitation checks a presented invitation link secret and
// passcode and, when both are right, issues or replaces the guest's
// credential. The credential comes back once in a protected buffer; the
// caller writes it to the guest and closes it. Only its digest is stored.
func (s *Service) RedeemGuestInvitation(ctx context.Context, tenant, partner, id, secret, passcode string) (*store.GuestRedemption, *secure.Secret, error) {
	digest, ok := secure.ShareSecretDigest(secret)
	if !ok {
		return nil, nil, store.ErrInvitationNotFound
	}
	return s.DB.RedeemGuestInvitation(ctx, tenant, partner, id, digest, passcode)
}

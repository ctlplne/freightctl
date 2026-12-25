package as4recv

import (
	"context"
	"errors"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/egress"
)

// PullConfig names the partner's MSH and the message partition channel
// (MPC) freightctl collects from. The PullRequest is signed with the
// agreement's receipt key: the partner authorises the pull by that
// signature, so only freightctl can empty its own channel.
//
// Username and PasswordReference, when set, add a digest-form
// UsernameToken to each PullRequest (in the ebms-role header) for partners
// that authorise pulls by a shared password as well; the password stays in
// its protected file and only a one-time digest of it is sent.
type PullConfig struct {
	Destination       secure.AS4Destination `json:"destination"`
	MPC               string                `json:"mpc"`
	Username          string                `json:"username,omitempty"`
	PasswordReference string                `json:"password_reference,omitempty"`
}

func (p *PullConfig) valid() bool {
	return p != nil && p.Destination.Valid() && secure.ValidAS4Token(p.MPC) && (p.Username == "") == (p.PasswordReference == "") &&
		(p.Username == "" || secure.ValidAS4Username(p.Username) && secure.ValidAS2CertificateReference(p.PasswordReference))
}

// PullResult is what one PullRequest came to.
//
//   - empty: the partner had nothing waiting on the channel (EBMS:0006).
//   - received: a new message was stored; duplicate: a resend of one
//     already stored (nothing new kept). Either way a signed receipt was
//     made and committed first; AnswerDelivered says whether the partner's
//     MSH took it. If it did not, the partner offers the message again and
//     the next pull answers it as a duplicate with a new receipt.
//   - refused: the message failed a check; nothing was kept and an ebMS
//     error signal naming Code was sent back. A refusal of a message whose
//     seal failed names no message (freightctl never echoes an identifier
//     it could not authenticate), so the partner may answer it with its own
//     error (Codes) and offer the message again until its retries run out.
//   - error_signal: the partner answered the pull itself with an ebMS error.
//   - unavailable: freightctl could not process the message now (database,
//     storage, key or authority); nothing was committed and no answer was
//     sent, so the partner offers it again later.
type PullResult struct {
	State           string   `json:"state"`
	PullID          string   `json:"pull_request_id"`
	MessageID       string   `json:"message_id,omitempty"`
	ReceiptID       string   `json:"receipt_message_id,omitempty"`
	AnswerDelivered bool     `json:"answer_delivered"`
	Code            string   `json:"code,omitempty"`
	Codes           []string `json:"partner_error_codes,omitempty"`
}

// ErrPullConfiguration means the agreement names no valid pull channel.
var ErrPullConfiguration = errors.New("AS4 agreement has no valid pull destination and channel")

// PullOnce sends one signed PullRequest, checks and stores whatever came
// back exactly as a pushed message would be, and sends the receipt (or the
// refusal) back to the partner as a separate signal.
func (h *Handler) PullOnce(ctx context.Context) (*PullResult, error) {
	p := h.cfg.Pull
	if !p.valid() {
		return nil, ErrPullConfiguration
	}
	select {
	case h.pulls <- struct{}{}:
		defer func() { <-h.pulls }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	now := h.now()
	pullID := secure.NewAS4MessageID("pull")
	result := &PullResult{PullID: pullID}
	envelope, err := h.signPull(pullID, stamp(now), p.MPC, now)
	if err != nil {
		return nil, err
	}
	ctx = egress.Configured(ctx)
	limit := h.custody.MaxFile + secure.MaxAS4Inbound + 16<<10
	answer, err := secure.PostAS4PullRequest(ctx, p.Destination, pullID, envelope, limit)
	if err != nil {
		return nil, err
	}
	defer answer.Close()
	switch {
	case answer.Empty:
		result.State = "empty"
		return result, nil
	case answer.Message == nil:
		result.State, result.Codes = "error_signal", answer.Codes
		return result, nil
	}
	work, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	o := h.processOpened(work, answer.Message, answer.ContentLength, limit, p.MPC)
	result.MessageID = o.messageID
	var signal []byte
	switch {
	case o.code != "":
		result.State, result.Code, result.MessageID = "refused", o.code, o.refTo
		if signal, err = secure.AS4ErrorEnvelope(secure.NewAS4MessageID("e"), stamp(h.now()), o.refTo, o.code, o.description); err != nil {
			return result, nil
		}
	case o.err != nil:
		result.State = "unavailable"
		return result, nil
	default:
		defer secure.Clear(o.receipt)
		result.State, result.ReceiptID, signal = "received", o.receiptID, o.receipt
		if o.duplicate {
			result.State = "duplicate"
		}
	}
	var refusal *secure.AS4ErrorSignal
	switch err = secure.PostAS4Signal(ctx, p.Destination, signal); {
	case err == nil:
		result.AnswerDelivered = true
	case errors.As(err, &refusal):
		result.Codes = refusal.Codes
	}
	return result, nil
}

func (h *Handler) signPull(id, timestamp, mpc string, now time.Time) ([]byte, error) {
	cert, err := secure.ReadSecret(h.cfg.ReceiptCert, secure.MaxAS2Certificate)
	if err != nil {
		return nil, err
	}
	defer cert.Close()
	key, err := secure.ReadSecret(h.cfg.ReceiptKey, secure.MaxAS2PrivateKey)
	if err != nil {
		return nil, err
	}
	defer key.Close()
	var token *secure.AS4UsernameToken
	if p := h.cfg.Pull; p.Username != "" {
		password, err := secure.ReadSecret(p.PasswordReference, secure.MaxAS4Password)
		if err != nil {
			return nil, err
		}
		defer password.Close()
		token = &secure.AS4UsernameToken{Username: p.Username, Password: password.Bytes}
	}
	return secure.SignAS4PullRequest(id, timestamp, mpc, cert.Bytes, key.Bytes, h.cfg.ReceiptPin, token, now)
}

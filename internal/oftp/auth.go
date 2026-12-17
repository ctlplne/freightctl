package oftp

import "fmt"

// ReasonChallengeResponse is ESID 11, "Invalid challenge response".
const ReasonChallengeResponse = 11

// AuthChallengeSize is the random number inside every AUCH (RFC 5024
// §5.3.17): 20 octets, fresh for each challenge.
const AuthChallengeSize = 20

// maxAuthCommand bounds an AUCH as read: the CMS envelope around 20 octets
// for an RSA key of up to 8192 bits stays far below it.
const maxAuthCommand = 16 << 10

// Authenticator performs secure authentication (SSIDAUTH Y, RFC 5024
// §4.2.4): each side proves it holds the private key of the certificate
// the other side has for it, by decrypting a random number sealed to that
// certificate. Like a locked note only the real partner can open and read
// back. Cryptography stays outside this package.
type Authenticator interface {
	// Challenge returns a fresh AUCHCHAL (20 random octets as a CMS
	// envelope to the partner's certificate) and a check, in constant
	// time, of the partner's AURP against those octets.
	Challenge() (challenge []byte, check func(response []byte) bool, err error)
	// Answer opens a challenge addressed to this station and returns its
	// 20 octets.
	Answer(challenge []byte) ([]byte, error)
}

// SECD is the change-direction command that opens each half of secure
// authentication.
func SECD() []byte { return []byte{CmdSECD} }

// AUCH carries a challenge: 'A', its length (2 octets, network order),
// then the challenge.
func AUCH(challenge []byte) ([]byte, error) {
	if len(challenge) < 1 || len(challenge) > maxAuthCommand-3 {
		return nil, fmt.Errorf("%w: challenge length", ErrProtocol)
	}
	return append([]byte{CmdAUCH, byte(len(challenge) >> 8), byte(len(challenge))}, challenge...), nil
}

// ParseAUCH returns the challenge of an AUCH whose length field matches.
func ParseAUCH(b []byte) ([]byte, error) {
	if len(b) < 4 || b[0] != CmdAUCH || int(b[1])<<8|int(b[2]) != len(b)-3 {
		return nil, fmt.Errorf("%w: not an authentication challenge", ErrProtocol)
	}
	return b[3:], nil
}

// AURP carries the decrypted 20 octets back: 'S' then the response.
func AURP(response []byte) ([]byte, error) {
	if len(response) != AuthChallengeSize {
		return nil, fmt.Errorf("%w: response length", ErrProtocol)
	}
	return append([]byte{CmdAURP}, response...), nil
}

// ParseAURP returns the 20 octets of an AURP.
func ParseAURP(b []byte) ([]byte, error) {
	if len(b) != 1+AuthChallengeSize || b[0] != CmdAURP {
		return nil, fmt.Errorf("%w: not an authentication response", ErrProtocol)
	}
	return b[1:], nil
}

// authExchange is one side's part of the four authentication messages
// after its SECD: challenge the partner, then answer the partner's
// challenge, or the other way round.
type authSide struct {
	auth  Authenticator
	send  func([]byte) error
	read  func(int) ([]byte, error)
	abort func(int, string) error
}

// next reads the partner's next command; an ESID ends authentication with
// the partner's reason.
func (a authSide) next(limit int) ([]byte, error) {
	b, err := a.read(limit)
	if err != nil {
		return nil, err
	}
	if b[0] == CmdESID {
		reason := -1
		if e, perr := ParseESID(b); perr == nil {
			reason = e.Reason
		}
		return nil, fmt.Errorf("%w: partner ended authentication with ESID %02d", ErrSession, reason)
	}
	return b, nil
}

// challenge sends an AUCH and checks the partner's AURP.
func (a authSide) challenge() error {
	challenge, check, err := a.auth.Challenge()
	if err != nil {
		return a.abort(ReasonAuthIncompatible, "no challenge can be sealed to the partner's certificate")
	}
	auch, err := AUCH(challenge)
	if err != nil {
		return a.abort(ReasonAuthIncompatible, "the challenge is too long")
	}
	if err = a.send(auch); err != nil {
		return err
	}
	b, err := a.next(maxAuthCommand)
	if err != nil {
		return err
	}
	response, err := ParseAURP(b)
	if err != nil {
		return a.abort(ReasonProtocol, "expected an authentication response")
	}
	if !check(response) {
		return a.abort(ReasonChallengeResponse, "invalid challenge response")
	}
	return nil
}

// answer reads the partner's AUCH and returns the decrypted octets.
func (a authSide) answer() error {
	b, err := a.next(maxAuthCommand)
	if err != nil {
		return err
	}
	challenge, err := ParseAUCH(b)
	if err != nil {
		return a.abort(ReasonProtocol, "expected an authentication challenge")
	}
	plain, err := a.auth.Answer(challenge)
	if err != nil || len(plain) != AuthChallengeSize {
		return a.abort(ReasonAuthIncompatible, "the challenge cannot be opened with this station's key")
	}
	aurp, err := AURP(plain)
	clear(plain)
	if err != nil {
		return err
	}
	return a.send(aurp)
}

// expectSECD reads the partner's change-direction command.
func (a authSide) expectSECD() error {
	b, err := a.next(64)
	if err != nil {
		return err
	}
	if len(b) != 1 || b[0] != CmdSECD {
		return a.abort(ReasonProtocol, "expected the security change direction")
	}
	return nil
}

// initiatorAuthenticate is the initiator's half (RFC 5024 §4.2.4): SECD,
// answer the responder's challenge, then after its SECD challenge it.
func initiatorAuthenticate(a authSide) error {
	if err := a.send(SECD()); err != nil {
		return err
	}
	if err := a.answer(); err != nil {
		return err
	}
	if err := a.expectSECD(); err != nil {
		return err
	}
	return a.challenge()
}

// responderAuthenticate is the responder's half: after the initiator's
// SECD, challenge it, then SECD and answer its challenge.
func responderAuthenticate(a authSide) error {
	if err := a.expectSECD(); err != nil {
		return err
	}
	if err := a.challenge(); err != nil {
		return err
	}
	if err := a.send(SECD()); err != nil {
		return err
	}
	return a.answer()
}

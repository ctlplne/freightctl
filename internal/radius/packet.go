package radius

import (
	"encoding/binary"
	"errors"
	"io"

	secure "github.com/ctlplne/freightctl/internal/crypto"
)

// Packet codes and attribute types used here (RFC 2865, RFC 3579).
const (
	codeAccessRequest   = 1
	codeAccessAccept    = 2
	codeAccessReject    = 3
	codeAccessChallenge = 11

	attrUserName             = 1
	attrUserPassword         = 2
	attrReplyMessage         = 18
	attrState                = 24
	attrClass                = 25
	attrNASIdentifier        = 32
	attrMessageAuthenticator = 80

	maxPacket = 4096
)

// radsecSecret is the shared secret RFC 6614 fixes for RADIUS over TLS:
// TLS carries the real protection, so the MD5 fields only need to agree.
var radsecSecret = []byte("radsec")

var ErrServer = errors.New("RADIUS server refused the exchange or is unavailable")

type attribute struct {
	kind  byte
	value []byte
}

type packet struct {
	code          byte
	identifier    byte
	authenticator [16]byte
	attributes    []attribute
}

func (p *packet) values(kind byte) [][]byte {
	var out [][]byte
	for _, a := range p.attributes {
		if a.kind == kind {
			out = append(out, a.value)
		}
	}
	return out
}

// encodeRequest builds an Access-Request with a Message-Authenticator
// first (the BlastRADIUS-era recommendation) and fills it in last.
func encodeRequest(identifier byte, authenticator []byte, attrs []attribute) ([]byte, error) {
	out := make([]byte, 20, 256)
	out[0], out[1] = codeAccessRequest, identifier
	copy(out[4:20], authenticator)
	out = append(out, attrMessageAuthenticator, 18)
	at := len(out)
	out = append(out, make([]byte, 16)...)
	for _, a := range attrs {
		if len(a.value) < 1 || len(a.value) > 253 {
			return nil, ErrInput
		}
		out = append(out, a.kind, byte(len(a.value)+2))
		out = append(out, a.value...)
	}
	if len(out) > maxPacket {
		return nil, ErrInput
	}
	binary.BigEndian.PutUint16(out[2:4], uint16(len(out)))
	copy(out[at:at+16], secure.RADIUSMessageAuthenticator(radsecSecret, out))
	return out, nil
}

// readPacket reads one length-framed packet from the TLS stream. started
// reports whether any byte of it arrived.
func readPacket(r io.Reader) ([]byte, bool, error) {
	header := make([]byte, 4)
	if n, err := io.ReadFull(r, header); err != nil {
		return nil, n > 0, ErrServer
	}
	n := int(binary.BigEndian.Uint16(header[2:4]))
	if n < 20 || n > maxPacket {
		return nil, true, ErrServer
	}
	data := make([]byte, n)
	copy(data, header)
	if _, err := io.ReadFull(r, data[4:]); err != nil {
		return nil, true, ErrServer
	}
	return data, true, nil
}

// decodeReply checks a reply against its request: the identifier, the
// Response Authenticator and exactly one valid Message-Authenticator (RFC
// 3579; required here for every reply, as the BlastRADIUS fixes advise).
// Only Accept, Reject and Challenge are answers to an Access-Request.
func decodeReply(data []byte, identifier byte, requestAuthenticator []byte) (*packet, error) {
	if len(data) < 20 || int(binary.BigEndian.Uint16(data[2:4])) != len(data) || data[1] != identifier {
		return nil, ErrServer
	}
	switch data[0] {
	case codeAccessAccept, codeAccessReject, codeAccessChallenge:
	default:
		return nil, ErrServer
	}
	if !secure.RADIUSEqual(secure.RADIUSResponseAuthenticator(radsecSecret, data, requestAuthenticator), data[4:20]) {
		return nil, ErrServer
	}
	p := &packet{code: data[0], identifier: data[1]}
	copy(p.authenticator[:], data[4:20])
	signed := -1
	for i := 20; i < len(data); {
		if i+2 > len(data) || data[i+1] < 2 || i+int(data[i+1]) > len(data) {
			return nil, ErrServer
		}
		kind, value := data[i], data[i+2:i+int(data[i+1])]
		if kind == attrMessageAuthenticator {
			if signed >= 0 || len(value) != 16 {
				return nil, ErrServer
			}
			signed = i + 2
		}
		p.attributes = append(p.attributes, attribute{kind: kind, value: value})
		i += int(data[i+1])
	}
	if signed < 0 {
		return nil, ErrServer
	}
	check := append([]byte(nil), data...)
	copy(check[4:20], requestAuthenticator)
	copy(check[signed:signed+16], make([]byte, 16))
	if !secure.RADIUSEqual(secure.RADIUSMessageAuthenticator(radsecSecret, check), data[signed:signed+16]) {
		return nil, ErrServer
	}
	return p, nil
}

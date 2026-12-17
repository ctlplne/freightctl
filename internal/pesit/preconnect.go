package pesit

import (
	"bytes"
	"io"
)

// The pre-connection exchange (PeSIT E 3.8.2) happens before the first
// protocol element: the requester sends 24 EBCDIC bytes ("PESIT" padded to
// 8, an identifier of up to 8, a password of up to 8) and the server
// answers ACK0 or NAK0 (4 EBCDIC bytes). Over TCP both travel as network
// units. It is not part of the protocol: freightctl authenticates the
// requester again in CONNECT (PI 3 and PI 5), so it accepts any
// pre-connection identity and relies on CONNECT alone.

// ebcdic maps the characters a pre-connection message may hold (code page
// 037: letters, digits, space and a few marks) to and from ASCII.
var toEBCDIC, fromEBCDIC = func() (map[byte]byte, map[byte]byte) {
	to, from := map[byte]byte{}, map[byte]byte{}
	add := func(a, e byte) { to[a], from[e] = e, a }
	for i := byte(0); i < 9; i++ {
		add('A'+i, 0xC1+i)
		add('J'+i, 0xD1+i)
		add('a'+i, 0x81+i)
		add('j'+i, 0x91+i)
	}
	for i := byte(0); i < 8; i++ {
		add('S'+i, 0xE2+i)
		add('s'+i, 0xA2+i)
	}
	for i := byte(0); i < 10; i++ {
		add('0'+i, 0xF0+i)
	}
	add(' ', 0x40)
	add('.', 0x4B)
	add('-', 0x60)
	add('_', 0x6D)
	return to, from
}()

// EBCDIC converts ASCII letters, digits, space and . - _ ; ok is false for
// anything else.
func EBCDIC(s string) ([]byte, bool) {
	out := make([]byte, len(s))
	for i := 0; i < len(s); i++ {
		e, ok := toEBCDIC[s[i]]
		if !ok {
			return nil, false
		}
		out[i] = e
	}
	return out, true
}

// ASCII converts EBCDIC back; ok is false for an unmapped byte.
func ASCII(b []byte) (string, bool) {
	out := make([]byte, len(b))
	for i, c := range b {
		a, ok := fromEBCDIC[c]
		if !ok {
			return "", false
		}
		out[i] = a
	}
	return string(out), true
}

func pad8(s string) string { return s + "        "[:8-len(s)] }

// PreconnectMessage builds message 1 for an identifier and password of at
// most 8 characters each.
func PreconnectMessage(id, password string) ([]byte, bool) {
	if len(id) > 8 || len(password) > 8 {
		return nil, false
	}
	return EBCDIC("PESIT   " + pad8(id) + pad8(password))
}

// IsPreconnect reports whether a first network unit is a pre-connection
// message rather than CONNECT.
func IsPreconnect(unit []byte) bool {
	prefix, _ := EBCDIC("PESIT   ")
	return len(unit) == 24 && bytes.HasPrefix(unit, prefix)
}

// ParsePreconnect returns the identifier and password of message 1.
func ParsePreconnect(unit []byte) (id, password string, ok bool) {
	if !IsPreconnect(unit) {
		return "", "", false
	}
	id, ok1 := ASCII(unit[8:16])
	password, ok2 := ASCII(unit[16:24])
	return trimSpaces(id), trimSpaces(password), ok1 && ok2
}

func trimSpaces(s string) string { return string(bytes.TrimRight([]byte(s), " ")) }

// PreconnectAnswer is message 2: ACK0 when accepted, NAK0 otherwise.
func PreconnectAnswer(accepted bool) []byte {
	if accepted {
		b, _ := EBCDIC("ACK0")
		return b
	}
	b, _ := EBCDIC("NAK0")
	return b
}

// WriteUnit sends raw bytes as one network unit (pre-connection only).
func WriteUnit(w io.Writer, b []byte) error {
	if len(b) == 0 || len(b) > MaxFPDU {
		return ErrProtocol
	}
	_, err := w.Write(append([]byte{byte(len(b) >> 8), byte(len(b))}, b...))
	return err
}

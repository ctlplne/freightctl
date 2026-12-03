package ldap

import (
	"bufio"
	"errors"
	"io"
)

// LDAP speaks BER (ASN.1 Basic Encoding Rules): every value is a tag byte,
// a length and the content, nested like boxes in boxes. This file packs and
// unpacks only the boxes freightctl's client needs, with size limits so a
// hostile server cannot make it allocate without bound.

var errProtocol = errors.New("malformed LDAP message")

const maxMessage = 1 << 20

func tlv(tag byte, content []byte) []byte {
	n := len(content)
	var length []byte
	switch {
	case n < 0x80:
		length = []byte{byte(n)}
	case n < 0x100:
		length = []byte{0x81, byte(n)}
	case n < 0x10000:
		length = []byte{0x82, byte(n >> 8), byte(n)}
	default:
		length = []byte{0x83, byte(n >> 16), byte(n >> 8), byte(n)}
	}
	out := make([]byte, 0, 1+len(length)+n)
	out = append(append(append(out, tag), length...), content...)
	return out
}

func concat(parts ...[]byte) []byte {
	var out []byte
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

func octets(tag byte, b []byte) []byte { return tlv(tag, b) }
func str(s string) []byte              { return tlv(0x04, []byte(s)) }
func seq(parts ...[]byte) []byte       { return tlv(0x30, concat(parts...)) }

// integer encodes a non-negative value in minimal two's complement.
func integer(tag byte, v int64) []byte {
	b := []byte{byte(v)}
	for v > 0x7f || v < -0x80 {
		v >>= 8
		b = append([]byte{byte(v)}, b...)
	}
	return tlv(tag, b)
}

type element struct {
	tag     byte
	content []byte
}

// readElement reads one whole top-level element from the stream.
func readElement(r *bufio.Reader) (element, error) {
	tag, err := r.ReadByte()
	if err != nil {
		return element{}, err
	}
	if tag&0x1f == 0x1f {
		return element{}, errProtocol
	}
	first, err := r.ReadByte()
	if err != nil {
		return element{}, err
	}
	n := int(first)
	if first&0x80 != 0 {
		count := int(first & 0x7f)
		if count == 0 || count > 3 {
			return element{}, errProtocol
		}
		n = 0
		for range count {
			b, err := r.ReadByte()
			if err != nil {
				return element{}, err
			}
			n = n<<8 | int(b)
		}
	}
	if n > maxMessage {
		return element{}, errProtocol
	}
	content := make([]byte, n)
	if _, err := io.ReadFull(r, content); err != nil {
		return element{}, err
	}
	return element{tag: tag, content: content}, nil
}

// parse splits the first element off b.
func parse(b []byte) (element, []byte, error) {
	if len(b) < 2 || b[0]&0x1f == 0x1f {
		return element{}, nil, errProtocol
	}
	tag, first, b := b[0], b[1], b[2:]
	n := int(first)
	if first&0x80 != 0 {
		count := int(first & 0x7f)
		if count == 0 || count > 3 || len(b) < count {
			return element{}, nil, errProtocol
		}
		n = 0
		for _, x := range b[:count] {
			n = n<<8 | int(x)
		}
		b = b[count:]
	}
	if n > len(b) {
		return element{}, nil, errProtocol
	}
	return element{tag: tag, content: b[:n]}, b[n:], nil
}

// children parses every element inside a constructed element.
func children(b []byte) ([]element, error) {
	var out []element
	for len(b) > 0 {
		e, rest, err := parse(b)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
		b = rest
		if len(out) > 100000 {
			return nil, errProtocol
		}
	}
	return out, nil
}

func (e element) int() (int64, error) {
	if len(e.content) == 0 || len(e.content) > 8 {
		return 0, errProtocol
	}
	v := int64(int8(e.content[0]))
	for _, b := range e.content[1:] {
		v = v<<8 | int64(b)
	}
	return v, nil
}

package crypto

import (
	"bufio"
	"bytes"
	"compress/zlib"
	"errors"
	"io"
)

// ErrCMSCompressed reports a virtual file that is not exactly one CMS
// CompressedData (RFC 3274) with ZLIB and id-data content, or whose ZLIB
// stream is damaged.
var ErrCMSCompressed = errors.New("not one well-formed CMS CompressedData (ZLIB) envelope")

var (
	oidCompressedData = []byte{0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x10, 0x01, 0x09} // 1.2.840.113549.1.9.16.1.9
	oidZlib           = []byte{0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x10, 0x03, 0x08} // 1.2.840.113549.1.9.16.3.8
	oidData           = []byte{0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01}             // 1.2.840.113549.1.7.1
)

// berStream reads BER tokens from a stream and counts consumed octets, so
// definite lengths can be checked without holding the file in memory.
type berStream struct {
	r   *bufio.Reader
	pos int64
	rec *bytes.Buffer // when set, every octet read is also recorded
}

type berHeader struct {
	class, tag  int
	constructed bool
	length      int64 // -1 when indefinite
	end         int64 // absolute end for definite lengths
}

func (s *berStream) byte() (byte, error) {
	c, err := s.r.ReadByte()
	if err != nil {
		if errors.Is(err, io.EOF) {
			return 0, ErrCMSCompressed
		}
		return 0, err
	}
	s.pos++
	if s.rec != nil {
		s.rec.WriteByte(c)
	}
	return c, nil
}

func (s *berStream) header() (berHeader, error) {
	c, err := s.byte()
	if err != nil {
		return berHeader{}, err
	}
	h := berHeader{class: int(c >> 6), constructed: c&0x20 != 0, tag: int(c & 0x1f)}
	if h.tag == 0x1f {
		return h, ErrCMSCompressed // high tag numbers never appear here
	}
	l, err := s.byte()
	if err != nil {
		return h, err
	}
	switch {
	case l == 0x80:
		if !h.constructed {
			return h, ErrCMSCompressed
		}
		h.length = -1
	case l < 0x80:
		h.length = int64(l)
	default:
		n := int(l & 0x7f)
		if n > 7 {
			return h, ErrCMSCompressed
		}
		for i := 0; i < n; i++ {
			c, err := s.byte()
			if err != nil {
				return h, err
			}
			h.length = h.length<<8 | int64(c)
		}
	}
	if h.length >= 0 {
		h.end = s.pos + h.length
	}
	return h, nil
}

func (s *berStream) expect(class, tag int, constructed bool) (berHeader, error) {
	h, err := s.header()
	if err == nil && (h.class != class || h.tag != tag || h.constructed != constructed) {
		err = ErrCMSCompressed
	}
	return h, err
}

func (s *berStream) exact(class, tag int, want []byte) error {
	h, err := s.expect(class, tag, false)
	if err != nil {
		return err
	}
	if h.length != int64(len(want)) {
		return ErrCMSCompressed
	}
	got := make([]byte, len(want))
	if _, err = io.ReadFull(s.r, got); err != nil {
		return ErrCMSCompressed
	}
	s.pos += int64(len(want))
	if !bytes.Equal(got, want) {
		return ErrCMSCompressed
	}
	return nil
}

// close ends a constructed value: its end-of-contents octets when
// indefinite, its exact length when definite.
func (s *berStream) close(h berHeader) error {
	if h.length < 0 {
		a, err := s.byte()
		if err != nil {
			return err
		}
		b, err := s.byte()
		if err != nil {
			return err
		}
		if a != 0 || b != 0 {
			return ErrCMSCompressed
		}
		return nil
	}
	if s.pos != h.end {
		return ErrCMSCompressed
	}
	return nil
}

// octets yields the content of one OCTET STRING, primitive or constructed
// from nested segments (at most four levels), in order.
type octets struct {
	s     *berStream
	stack []berHeader // open constructed strings
	left  int64       // octets left in the current primitive segment
	done  bool
}

func (o *octets) Read(p []byte) (int, error) {
	for o.left == 0 {
		if o.done {
			return 0, io.EOF
		}
		if len(o.stack) == 0 {
			o.done = true
			return 0, io.EOF
		}
		top := o.stack[len(o.stack)-1]
		if top.length >= 0 && o.s.pos == top.end {
			o.stack = o.stack[:len(o.stack)-1]
			continue
		}
		if top.length < 0 {
			if b, err := o.s.r.Peek(2); err == nil && b[0] == 0 && b[1] == 0 {
				if err = o.s.close(top); err != nil {
					return 0, err
				}
				o.stack = o.stack[:len(o.stack)-1]
				continue
			}
		}
		h, err := o.s.header()
		if err != nil {
			return 0, err
		}
		if h.class != 0 || h.tag != 4 || (h.length >= 0 && top.length >= 0 && h.end > top.end) {
			return 0, ErrCMSCompressed
		}
		if h.constructed {
			if len(o.stack) >= 4 {
				return 0, ErrCMSCompressed
			}
			o.stack = append(o.stack, h)
			continue
		}
		o.left = h.length
	}
	if int64(len(p)) > o.left {
		p = p[:o.left]
	}
	n, err := o.s.r.Read(p)
	o.s.pos += int64(n)
	o.left -= int64(n)
	if errors.Is(err, io.EOF) {
		if o.left > 0 {
			return n, ErrCMSCompressed
		}
		err = nil
	}
	return n, err
}

// ReadByte lets flate read exactly up to the end of the ZLIB stream instead
// of buffering ahead, so octets after it are still seen and refused.
func (o *octets) ReadByte() (byte, error) {
	var b [1]byte
	for {
		n, err := o.Read(b[:])
		if n == 1 {
			return b[0], nil
		}
		if err != nil {
			return 0, err
		}
	}
}

// cmsCompressed is the decompressed stream. It returns io.EOF only after the
// ZLIB stream ended exactly at the end of the content and every enclosing
// structure closed properly.
type cmsCompressed struct {
	s       *berStream
	content *octets
	inflate io.ReadCloser
	closers []berHeader // outermost first
	err     error
}

func (c *cmsCompressed) Read(p []byte) (int, error) {
	if c.err != nil {
		return 0, c.err
	}
	n, err := c.inflate.Read(p)
	if errors.Is(err, io.EOF) {
		err = c.finish()
		if err == nil {
			err = io.EOF
		}
	} else if err != nil {
		err = ErrCMSCompressed
	}
	if err != nil {
		c.err = err
	}
	return n, err
}

func (c *cmsCompressed) finish() error {
	// Nothing may follow the ZLIB stream inside the content.
	var one [1]byte
	if n, err := c.content.Read(one[:]); n != 0 || !errors.Is(err, io.EOF) {
		return ErrCMSCompressed
	}
	for i := len(c.closers) - 1; i >= 0; i-- {
		if err := c.s.close(c.closers[i]); err != nil {
			return err
		}
	}
	// The envelope is the whole virtual file.
	if _, err := c.s.r.Peek(1); !errors.Is(err, io.EOF) {
		return ErrCMSCompressed
	}
	return nil
}

// OpenCMSCompressed reads a CMS ContentInfo holding CompressedData with the
// ZLIB algorithm and id-data content, in DER or BER (indefinite lengths and
// segmented OCTET STRINGs, as BouncyCastle streams it), and returns the
// decompressed octets as they arrive. The returned reader reports
// ErrCMSCompressed for any structural or ZLIB error, including octets after
// the content. Callers bound both the envelope and the decompressed size.
func OpenCMSCompressed(r io.Reader) (io.Reader, error) {
	s := &berStream{r: bufio.NewReaderSize(r, 32<<10)}
	var closers []berHeader
	open := func(class, tag int) error {
		h, err := s.expect(class, tag, true)
		if err == nil {
			closers = append(closers, h)
		}
		return err
	}
	// ContentInfo { id-ct-compressedData, [0] { CompressedData { 0,
	// AlgorithmIdentifier { zlib [NULL] }, EncapsulatedContentInfo {
	// id-data, [0] { OCTET STRING } } } } }
	if err := open(0, 16); err != nil {
		return nil, err
	}
	if err := s.exact(0, 6, oidCompressedData); err != nil {
		return nil, err
	}
	if err := open(2, 0); err != nil {
		return nil, err
	}
	if err := open(0, 16); err != nil {
		return nil, err
	}
	if err := s.exact(0, 2, []byte{0}); err != nil {
		return nil, err
	}
	alg, err := s.expect(0, 16, true)
	if err != nil {
		return nil, err
	}
	if err = s.exact(0, 6, oidZlib); err != nil {
		return nil, err
	}
	if alg.length < 0 || s.pos != alg.end {
		if b, err := s.r.Peek(2); err == nil && b[0] == 0x05 && b[1] == 0x00 {
			s.r.Discard(2)
			s.pos += 2
		}
	}
	if err = s.close(alg); err != nil {
		return nil, err
	}
	if err = open(0, 16); err != nil {
		return nil, err
	}
	if err = s.exact(0, 6, oidData); err != nil {
		return nil, err
	}
	if err = open(2, 0); err != nil {
		return nil, err
	}
	h, err := s.expect(0, 4, false)
	content := &octets{s: s}
	if err != nil {
		if h.class != 0 || h.tag != 4 || !h.constructed {
			return nil, ErrCMSCompressed
		}
		content.stack = []berHeader{h}
	} else {
		content.left = h.length
		content.stack = []berHeader{{length: h.length, end: h.end}}
	}
	inflate, err := zlib.NewReader(content)
	if err != nil {
		return nil, ErrCMSCompressed
	}
	return &cmsCompressed{s: s, content: content, inflate: inflate, closers: closers}, nil
}

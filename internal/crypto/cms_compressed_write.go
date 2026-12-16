package crypto

import (
	"compress/zlib"
	"errors"
	"io"
)

// CMSCompressedLayout fixes a DER CMS CompressedData envelope (RFC 3274,
// ZLIB, id-data, algorithm parameters absent) for one source: the size of
// its ZLIB stream and of the whole envelope. Go's ZLIB encoder is
// deterministic for the same input, level and toolchain, so the same source
// always yields the same envelope octets: the size can be announced before
// sending (OFTP's SFIDFSIZ) and every attempt sends the same virtual file.
type CMSCompressedLayout struct {
	ZlibSize int64
	Size     int64
}

func derLength(n int64) []byte {
	if n < 0x80 {
		return []byte{byte(n)}
	}
	var b []byte
	for v := n; v > 0; v >>= 8 {
		b = append([]byte{byte(v)}, b...)
	}
	return append([]byte{0x80 | byte(len(b))}, b...)
}

func derHeader(tag byte, n int64) []byte { return append([]byte{tag}, derLength(n)...) }

// header returns the envelope's octets before the ZLIB stream; nothing
// follows the stream.
func (l CMSCompressedLayout) header() []byte {
	octets := derHeader(0x04, l.ZlibSize)
	explicit := derHeader(0xa0, int64(len(octets))+l.ZlibSize)
	dataOID := append(derHeader(0x06, int64(len(oidData))), oidData...)
	encapLen := int64(len(dataOID)+len(explicit)+len(octets)) + l.ZlibSize
	encap := derHeader(0x30, encapLen)
	zlibOID := append(derHeader(0x06, int64(len(oidZlib))), oidZlib...)
	algorithm := append(derHeader(0x30, int64(len(zlibOID))), zlibOID...)
	version := []byte{0x02, 0x01, 0x00}
	cdLen := int64(len(version)+len(algorithm)+len(encap)) + encapLen
	cd := derHeader(0x30, cdLen)
	content := derHeader(0xa0, int64(len(cd))+cdLen)
	typeOID := append(derHeader(0x06, int64(len(oidCompressedData))), oidCompressedData...)
	outerLen := int64(len(typeOID)+len(content)+len(cd)) + cdLen
	out := derHeader(0x30, outerLen)
	for _, part := range [][]byte{typeOID, content, cd, version, algorithm, encap, dataOID, explicit, octets} {
		out = append(out, part...)
	}
	return out
}

type countWriter struct{ n int64 }

func (c *countWriter) Write(p []byte) (int, error) { c.n += int64(len(p)); return len(p), nil }

// MeasureCMSCompressed reads the source once and returns the envelope's
// layout.
func MeasureCMSCompressed(source io.Reader) (CMSCompressedLayout, error) {
	counter := &countWriter{}
	z, err := zlib.NewWriterLevel(counter, zlib.DefaultCompression)
	if err != nil {
		return CMSCompressedLayout{}, err
	}
	if _, err = io.Copy(z, source); err != nil {
		return CMSCompressedLayout{}, err
	}
	if err = z.Close(); err != nil {
		return CMSCompressedLayout{}, err
	}
	l := CMSCompressedLayout{ZlibSize: counter.n}
	l.Size = int64(len(l.header())) + l.ZlibSize
	return l, nil
}

// ErrCMSCompressedChanged reports a source whose envelope no longer has
// the measured layout (the source or the encoder changed).
var ErrCMSCompressedChanged = errors.New("the CMS compressed envelope differs from its measured layout")

// CMSCompressedReader streams the envelope for source with the measured
// layout. It fails rather than send an envelope of another size.
func CMSCompressedReader(source io.Reader, l CMSCompressedLayout) io.ReadCloser {
	pr, pw := io.Pipe()
	go func() {
		counter := &countWriter{}
		if _, err := pw.Write(l.header()); err != nil {
			return
		}
		z, err := zlib.NewWriterLevel(io.MultiWriter(pw, counter), zlib.DefaultCompression)
		if err == nil {
			_, err = io.Copy(z, source)
		}
		if err == nil {
			err = z.Close()
		}
		if err == nil && counter.n != l.ZlibSize {
			err = ErrCMSCompressedChanged
		}
		pw.CloseWithError(err)
	}()
	return pr
}

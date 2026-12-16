package crypto

import (
	"bytes"
	"compress/zlib"
	"errors"
	"io"
	"testing"
)

func derTLV(tag byte, content []byte) []byte {
	n := len(content)
	var l []byte
	switch {
	case n < 0x80:
		l = []byte{byte(n)}
	case n < 0x100:
		l = []byte{0x81, byte(n)}
	case n < 0x10000:
		l = []byte{0x82, byte(n >> 8), byte(n)}
	default:
		l = []byte{0x83, byte(n >> 16), byte(n >> 8), byte(n)}
	}
	return append(append([]byte{tag}, l...), content...)
}

func berIndef(tag byte, parts ...[]byte) []byte {
	out := []byte{tag, 0x80}
	for _, p := range parts {
		out = append(out, p...)
	}
	return append(out, 0, 0)
}

func zlibBytes(t *testing.T, data []byte) []byte {
	var b bytes.Buffer
	w := zlib.NewWriter(&b)
	w.Write(data)
	w.Close()
	return b.Bytes()
}

// compressedDER builds the definite-length form; compressedBER the
// BouncyCastle streaming form: indefinite lengths, the algorithm without
// parameters and the content in 1000-octet segments.
func compressedDER(z []byte) []byte {
	alg := derTLV(0x30, append(derTLV(0x06, oidZlib), 0x05, 0x00))
	encap := derTLV(0x30, append(derTLV(0x06, oidData), derTLV(0xa0, derTLV(0x04, z))...))
	cd := derTLV(0x30, append(append(derTLV(0x02, []byte{0}), alg...), encap...))
	return derTLV(0x30, append(derTLV(0x06, oidCompressedData), derTLV(0xa0, cd)...))
}

func compressedBER(z []byte) []byte {
	var segments [][]byte
	for len(z) > 0 {
		n := min(1000, len(z))
		segments = append(segments, derTLV(0x04, z[:n]))
		z = z[n:]
	}
	content := berIndef(0x24, segments...)
	encap := berIndef(0x30, derTLV(0x06, oidData), berIndef(0xa0, content))
	cd := berIndef(0x30, derTLV(0x02, []byte{0}), derTLV(0x30, derTLV(0x06, oidZlib)), encap)
	return berIndef(0x30, derTLV(0x06, oidCompressedData), berIndef(0xa0, cd))
}

func decompress(wire []byte) ([]byte, error) {
	r, err := OpenCMSCompressed(bytes.NewReader(wire))
	if err != nil {
		return nil, err
	}
	return io.ReadAll(r)
}

func TestOpenCMSCompressedReadsDERAndStreamingBER(t *testing.T) {
	original := bytes.Repeat([]byte("ORDER;4711;2026-12-04;PART-0815;12;PCS\r\n"), 5000)
	z := zlibBytes(t, original)
	for name, wire := range map[string][]byte{"DER": compressedDER(z), "BER": compressedBER(z)} {
		got, err := decompress(wire)
		if err != nil || !bytes.Equal(got, original) {
			t.Fatalf("%s: %v (%d octets)", name, err, len(got))
		}
	}
}

func TestOpenCMSCompressedRefusesDamagedEnvelopes(t *testing.T) {
	original := []byte("hello compressed world, hello compressed world")
	z := zlibBytes(t, original)
	der, ber := compressedDER(z), compressedBER(z)
	damagedZ := bytes.Clone(z)
	damagedZ[len(damagedZ)-1] ^= 1 // Adler-32 checksum
	otherOID := bytes.Clone(der)
	otherOID[bytes.Index(otherOID, oidZlib)+len(oidZlib)-1] = 0x09
	cases := map[string][]byte{
		"trailing octets after BER": append(bytes.Clone(ber), 0x05, 0x00),
		"trailing octets after DER": append(bytes.Clone(der), 0x00),
		"missing end-of-contents":   ber[:len(ber)-2],
		"truncated":                 der[:len(der)/2],
		"damaged zlib":              compressedDER(damagedZ),
		"other algorithm":           otherOID,
		"octets after the zlib":     compressedDER(append(bytes.Clone(z), 'x')),
		"not compressed data":       derTLV(0x30, derTLV(0x06, oidData)),
		"empty":                     {},
	}
	for name, wire := range cases {
		if _, err := decompress(wire); !errors.Is(err, ErrCMSCompressed) {
			t.Fatalf("%s accepted: %v", name, err)
		}
	}
}

func TestCMSCompressedWriterRoundTripsThroughTheReader(t *testing.T) {
	for _, original := range [][]byte{[]byte("x"), bytes.Repeat([]byte("ORDER;4711;PART-0815;12;PCS\r\n"), 40000), randomish(300000)} {
		layout, err := MeasureCMSCompressed(bytes.NewReader(original))
		if err != nil {
			t.Fatal(err)
		}
		envelope, err := io.ReadAll(CMSCompressedReader(bytes.NewReader(original), layout))
		if err != nil || int64(len(envelope)) != layout.Size {
			t.Fatalf("envelope %d octets, layout %+v: %v", len(envelope), layout, err)
		}
		again, _ := io.ReadAll(CMSCompressedReader(bytes.NewReader(original), layout))
		if !bytes.Equal(envelope, again) {
			t.Fatal("the same source gave two envelopes")
		}
		if got, err := decompress(envelope); err != nil || !bytes.Equal(got, original) {
			t.Fatalf("round trip: %v", err)
		}
		if _, err := io.ReadAll(CMSCompressedReader(bytes.NewReader(append(bytes.Clone(original), 'y')), layout)); !errors.Is(err, ErrCMSCompressedChanged) {
			t.Fatalf("a changed source streamed: %v", err)
		}
	}
}

func randomish(n int) []byte {
	out := make([]byte, n)
	x := uint32(2463534242)
	for i := range out {
		x ^= x << 13
		x ^= x >> 17
		x ^= x << 5
		out[i] = byte(x)
	}
	return out
}

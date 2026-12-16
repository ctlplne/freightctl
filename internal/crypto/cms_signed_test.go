package crypto

import (
	"bytes"
	"crypto/x509"
	"errors"
	"io"
	"testing"

	"github.com/digitorus/pkcs7"
)

func signedFile(t *testing.T, id as4Identity, content []byte, suite int) []byte {
	t.Helper()
	digest, algorithm, _ := oftpAlgorithms(suite)
	signer, public := parseAS2Leaf(id.cert, id.pin, x509.KeyUsageDigitalSignature, as4TestNow)
	private := parseAS2PrivateKey(id.pkcs8, public)
	signed, err := pkcs7.NewSignedData(content)
	if err != nil {
		t.Fatal(err)
	}
	signed.SetDigestAlgorithm(digest)
	signed.SetEncryptionAlgorithm(algorithm)
	if err = signed.AddSigner(signer, private, pkcs7.SignerInfoConfig{}); err != nil {
		t.Fatal(err)
	}
	wire, err := signed.Finish()
	if err != nil {
		t.Fatal(err)
	}
	return wire
}

func openSigned(wire []byte, suite int, id as4Identity) ([]byte, error) {
	r, err := OpenCMSSigned(bytes.NewReader(wire), suite, id.cert, id.pin, as4TestNow)
	if err != nil {
		return nil, err
	}
	return io.ReadAll(r)
}

func TestOpenCMSSignedVerifiesThePinnedSignerAfterTheLastOctet(t *testing.T) {
	partner, other := newAS4Identity(t, "OFTP partner"), newAS4Identity(t, "someone else")
	content := bytes.Repeat([]byte("ORDER;4711;2026-12-04;PART-0815;12;PCS\r\n"), 8000)
	for _, suite := range []int{OFTPSuiteAESSHA256, OFTPSuiteAESSHA512} {
		wire := signedFile(t, partner, content, suite)
		if got, err := openSigned(wire, suite, partner); err != nil || !bytes.Equal(got, content) {
			t.Fatalf("suite %d: %v", suite, err)
		}
		tampered := bytes.Clone(wire)
		tampered[bytes.Index(tampered, content[:40])+100] ^= 1
		otherSuite := map[int]int{OFTPSuiteAESSHA256: OFTPSuiteAESSHA512, OFTPSuiteAESSHA512: OFTPSuiteAESSHA256}[suite]
		for name, err := range map[string]error{
			"another signer":  func() error { _, err := openSigned(signedFile(t, other, content, suite), suite, partner); return err }(),
			"other pin":       func() error { _, err := openSigned(wire, suite, other); return err }(),
			"changed content": func() error { _, err := openSigned(tampered, suite, partner); return err }(),
			"other suite":     func() error { _, err := openSigned(wire, otherSuite, partner); return err }(),
			"trailing octets": func() error { _, err := openSigned(append(bytes.Clone(wire), 0), suite, partner); return err }(),
			"truncated":       func() error { _, err := openSigned(wire[:len(wire)-10], suite, partner); return err }(),
			"compressed data": func() error { _, err := openSigned(compressedDER(zlibBytes(t, content)), suite, partner); return err }(),
		} {
			if !errors.Is(err, ErrCMSSigned) {
				t.Fatalf("suite %d %s: %v", suite, name, err)
			}
		}
	}
}

func TestPrepareCMSSignedBuildsWhatBothVerifiersAccept(t *testing.T) {
	station, other := newAS4Identity(t, "freightctl station"), newAS4Identity(t, "someone else")
	content := bytes.Repeat([]byte("DESADV;9001;2026-12-04;PALLET-17;1;PAL\n"), 9000)
	for _, suite := range []int{OFTPSuiteAESSHA256, OFTPSuiteAESSHA512} {
		layout, err := PrepareCMSSigned(bytes.NewReader(content), int64(len(content)), suite, station.cert, station.pkcs8, station.pin, as4TestNow)
		if err != nil {
			t.Fatal(err)
		}
		envelope, err := io.ReadAll(layout.Reader(bytes.NewReader(content)))
		if err != nil || int64(len(envelope)) != layout.Size {
			t.Fatalf("suite %d: %d octets for layout %d: %v", suite, len(envelope), layout.Size, err)
		}
		again, _ := PrepareCMSSigned(bytes.NewReader(content), int64(len(content)), suite, station.cert, station.pkcs8, station.pin, as4TestNow)
		if second, _ := io.ReadAll(again.Reader(bytes.NewReader(content))); !bytes.Equal(second, envelope) {
			t.Fatal("the same source signed to different envelopes")
		}
		// This package's streaming verifier, and the pkcs7 library.
		if got, err := openSigned(envelope, suite, station); err != nil || !bytes.Equal(got, content) {
			t.Fatalf("suite %d: streaming verifier: %v", suite, err)
		}
		parsed, err := pkcs7.Parse(envelope)
		if err != nil || !bytes.Equal(parsed.Content, content) || parsed.VerifyWithChainAtTime(nil, as4TestNow) != nil {
			t.Fatalf("suite %d: pkcs7 library: %v", suite, err)
		}
		if _, err := openSigned(envelope, suite, other); !errors.Is(err, ErrCMSSigned) {
			t.Fatal("another pin accepted")
		}
		changed := bytes.Clone(content)
		changed[10] ^= 1
		if _, err := io.ReadAll(layout.Reader(bytes.NewReader(changed))); err == nil {
			t.Fatal("a changed source streamed under the old signature")
		}
	}
	if _, err := PrepareCMSSigned(bytes.NewReader(content), int64(len(content)), OFTPSuiteAESSHA256, station.cert, other.pkcs8, station.pin, as4TestNow); !errors.Is(err, ErrCMSSigned) {
		t.Fatal("a key that does not belong to the certificate signed")
	}
}

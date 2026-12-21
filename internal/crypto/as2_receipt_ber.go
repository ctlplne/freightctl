package crypto

import (
	"bytes"
	"encoding/asn1"
)

// Stock streaming SignedData uses indefinite lengths for five containers.
// Leave the optional leaf certificate, digest set and signer set in their
// original encoding. The detached verifier checks their structure and signed
// attributes against the configured peer certificate.
func as2ReceiptFromStreamingCMS(signature []byte) ([]byte, bool) {
	if len(signature) > MaxAS2CMSSignature {
		return nil, false
	}
	input := as2ReceiptCMSCursor{remaining: signature}
	if !input.marker(0x30, 0x80) {
		return nil, false
	}
	typeOID := input.definite(0x06)
	if typeOID == nil || !input.marker(0xa0, 0x80) || !input.marker(0x30, 0x80) {
		return nil, false
	}
	version := input.definite(0x02)
	digests := input.definite(0x31)
	if version == nil || digests == nil || !input.marker(0x30, 0x80) {
		return nil, false
	}
	contentOID := input.definite(0x06)
	if contentOID == nil || !input.marker(0, 0) {
		return nil, false
	}
	var certificate []byte
	if input.marker(0xa0, 0x80) {
		certificate = input.definite(0x30)
		if certificate == nil || !input.marker(0, 0) {
			return nil, false
		}
	}
	signers := input.definite(0x31)
	if signers == nil || !bytes.Equal(input.remaining, []byte{0, 0, 0, 0, 0, 0}) {
		return nil, false
	}
	content, err := as2ReceiptDERWrapper(0, asn1.TagSequence, contentOID)
	if err != nil {
		return nil, false
	}
	fields := [][]byte{version, digests, content}
	if certificate != nil {
		certificates, err := as2ReceiptDERWrapper(2, 0, certificate)
		if err != nil {
			return nil, false
		}
		fields = append(fields, certificates)
	}
	fields = append(fields, signers)
	signed, err := as2ReceiptDERWrapper(0, asn1.TagSequence, fields...)
	if err != nil {
		return nil, false
	}
	wrapper, err := as2ReceiptDERWrapper(2, 0, signed)
	if err != nil {
		return nil, false
	}
	der, err := as2ReceiptDERWrapper(0, asn1.TagSequence, typeOID, wrapper)
	return der, err == nil && len(der) <= MaxAS2CMSSignature
}

type as2ReceiptCMSCursor struct {
	remaining []byte
}

func (c *as2ReceiptCMSCursor) marker(tag, length byte) bool {
	rest, ok := bytes.CutPrefix(c.remaining, []byte{tag, length})
	if ok {
		c.remaining = rest
	}
	return ok
}

func (c *as2ReceiptCMSCursor) definite(tag byte) []byte {
	if len(c.remaining) == 0 || c.remaining[0] != tag {
		return nil
	}
	var field asn1.RawValue
	rest, err := asn1.Unmarshal(c.remaining, &field)
	if err != nil {
		return nil
	}
	c.remaining = rest
	return field.FullBytes
}

func as2ReceiptDERWrapper(class, tag int, fields ...[]byte) ([]byte, error) {
	return asn1.Marshal(asn1.RawValue{Class: class, Tag: tag, IsCompound: true, Bytes: bytes.Join(fields, nil)})
}

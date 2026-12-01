package crypto

import (
	"bytes"
	"encoding/asn1"
)

// as2EnvelopeFromStreamingCMS accepts the stock peer's five indefinite-length
// wrappers and its sequence of definite OCTET STRING ciphertext chunks. The
// regular DER envelope reader still checks every algorithm, recipient and IV.
func as2EnvelopeFromStreamingCMS(wire []byte) ([]byte, bool) {
	if len(wire) == 0 || len(wire) > MaxAS2Envelope {
		return nil, false
	}
	input := as2ReceiptCMSCursor{remaining: wire}
	if !input.marker(0x30, 0x80) {
		return nil, false
	}
	typeOID := input.definite(0x06)
	if typeOID == nil || !input.marker(0xa0, 0x80) || !input.marker(0x30, 0x80) {
		return nil, false
	}
	version := input.definite(0x02)
	recipients := input.definite(0x31)
	if version == nil || recipients == nil || !input.marker(0x30, 0x80) {
		return nil, false
	}
	contentOID := input.definite(0x06)
	algorithm := input.definite(0x30)
	if contentOID == nil || algorithm == nil || !input.marker(0xa0, 0x80) {
		return nil, false
	}
	var ciphertext []byte
	chunks := 0
	for len(input.remaining) != 0 && !bytes.HasPrefix(input.remaining, []byte{0, 0}) {
		chunk := input.definite(0x04)
		if chunk == nil || chunks == 4096 {
			return nil, false
		}
		var octets []byte
		if !exactCMSDER(chunk, &octets) || len(octets) == 0 ||
			len(ciphertext)+len(octets) > MaxAS2SignedMessage+16 {
			return nil, false
		}
		ciphertext = append(ciphertext, octets...)
		chunks++
	}
	if chunks == 0 || len(ciphertext)%16 != 0 ||
		!bytes.Equal(input.remaining, []byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0}) {
		return nil, false
	}
	content, err := asn1.Marshal(asn1.RawValue{Class: 2, Tag: 0, Bytes: ciphertext})
	if err != nil {
		return nil, false
	}
	encrypted, err := as2ReceiptDERWrapper(0, asn1.TagSequence, contentOID, algorithm, content)
	if err != nil {
		return nil, false
	}
	envelope, err := as2ReceiptDERWrapper(0, asn1.TagSequence, version, recipients, encrypted)
	if err != nil {
		return nil, false
	}
	wrapper, err := as2ReceiptDERWrapper(2, 0, envelope)
	if err != nil {
		return nil, false
	}
	der, err := as2ReceiptDERWrapper(0, asn1.TagSequence, typeOID, wrapper)
	return der, err == nil && len(der) <= MaxAS2Envelope
}

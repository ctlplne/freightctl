package crypto

import (
	"encoding/asn1"
	"testing"
)

// OpenAS2 sends a detached CMS receipt with no certificate set. The pinned
// certificate remains the only key allowed to verify its signer identifier.
func TestAS2ReceiptCMSWithoutEmbeddedCertificateUsesPinnedPeer(t *testing.T) {
	peer := newAS4Identity(t, "openas2-receiver")
	report := []byte("Content-Type: multipart/report\r\n\r\nstock report\r\n")
	signed, err := SignAS2DetachedCMSUntimed(report, peer.cert, peer.pkcs8, peer.pin, as4TestNow)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyAS2ReceiptCMS(report, signed, peer.cert, peer.pin, as4TestNow); err != nil {
		t.Fatal("original certificate-bearing CMS was refused", err)
	}
	withoutCertificate := removeAS2CMSCertificate(t, signed)
	if err := VerifyAS2ReceiptCMS(report, withoutCertificate, peer.cert, peer.pin, as4TestNow); err != nil {
		t.Fatal("pinned signer was refused when CMS omitted its certificate", err)
	}
	streamed := streamAS2CMSWithoutCertificate(t, withoutCertificate)
	if err := VerifyAS2ReceiptCMS(report, streamed, peer.cert, peer.pin, as4TestNow); err != nil {
		t.Fatal("OpenAS2-style streaming CMS without certificate was refused", err)
	}
	if err := VerifyAS2ReceiptCMS(append([]byte(nil), report[:len(report)-1]...), withoutCertificate, peer.cert, peer.pin, as4TestNow); err == nil {
		t.Fatal("modified report was accepted")
	}
	if err := VerifyAS2ReceiptCMS(append([]byte(nil), report[:len(report)-1]...), streamed, peer.cert, peer.pin, as4TestNow); err == nil {
		t.Fatal("modified streaming report was accepted")
	}
	other := newAS4Identity(t, "other-receiver")
	if err := VerifyAS2ReceiptCMS(report, withoutCertificate, other.cert, other.pin, as4TestNow); err == nil {
		t.Fatal("wrong pinned signer was accepted")
	}
	if err := VerifyAS2ReceiptCMS(report, withoutCertificate, peer.cert, other.pin, as4TestNow); err == nil {
		t.Fatal("wrong certificate digest was accepted")
	}
}

func removeAS2CMSCertificate(t *testing.T, wire []byte) []byte {
	t.Helper()
	var root, wrapper, signedData asn1.RawValue
	if rest, err := asn1.Unmarshal(wire, &root); err != nil || len(rest) != 0 {
		t.Fatal("invalid test CMS root", err)
	}
	oid := asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}
	encodedOID, _ := asn1.Marshal(oid)
	if len(root.Bytes) < len(encodedOID) || string(root.Bytes[:len(encodedOID)]) != string(encodedOID) {
		t.Fatal("invalid test CMS content type")
	}
	if rest, err := asn1.Unmarshal(root.Bytes[len(encodedOID):], &wrapper); err != nil || len(rest) != 0 {
		t.Fatal("invalid test CMS wrapper", err)
	}
	if rest, err := asn1.Unmarshal(wrapper.Bytes, &signedData); err != nil || len(rest) != 0 {
		t.Fatal("invalid test CMS signed data", err)
	}
	fields := signedData.Bytes
	parts := make([]asn1.RawValue, 0, 4)
	removed := false
	for len(fields) > 0 {
		var part asn1.RawValue
		var err error
		fields, err = asn1.Unmarshal(fields, &part)
		if err != nil {
			t.Fatal("invalid test CMS field", err)
		}
		if part.Class == 2 && part.Tag == 0 {
			if removed {
				t.Fatal("test CMS had multiple certificate sets")
			}
			removed = true
		} else {
			parts = append(parts, part)
		}
	}
	if !removed || len(parts) != 4 {
		t.Fatal("test CMS did not contain exactly one certificate set")
	}
	var bytes []byte
	for _, part := range parts {
		bytes = append(bytes, part.FullBytes...)
	}
	signedData.Bytes = bytes
	signedData.FullBytes = nil
	inner, err := asn1.Marshal(signedData)
	if err != nil {
		t.Fatal(err)
	}
	wrapper.Bytes = inner
	wrapper.FullBytes = nil
	wrapped, err := asn1.Marshal(wrapper)
	if err != nil {
		t.Fatal(err)
	}
	root.Bytes = append(encodedOID, wrapped...)
	root.FullBytes = nil
	result, err := asn1.Marshal(root)
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func streamAS2CMSWithoutCertificate(t *testing.T, wire []byte) []byte {
	t.Helper()
	var root, wrapper, signedData asn1.RawValue
	if rest, err := asn1.Unmarshal(wire, &root); err != nil || len(rest) != 0 {
		t.Fatal("invalid test CMS root", err)
	}
	var typeOID asn1.RawValue
	fields, err := asn1.Unmarshal(root.Bytes, &typeOID)
	if err != nil {
		t.Fatal(err)
	}
	if rest, err := asn1.Unmarshal(fields, &wrapper); err != nil || len(rest) != 0 {
		t.Fatal("invalid test CMS wrapper", err)
	}
	if rest, err := asn1.Unmarshal(wrapper.Bytes, &signedData); err != nil || len(rest) != 0 {
		t.Fatal("invalid test CMS signed data", err)
	}
	fields = signedData.Bytes
	parts := make([]asn1.RawValue, 4)
	for i := range parts {
		fields, err = asn1.Unmarshal(fields, &parts[i])
		if err != nil {
			t.Fatal("invalid test CMS field", err)
		}
	}
	if len(fields) != 0 {
		t.Fatal("unexpected extra test CMS field")
	}
	result := []byte{0x30, 0x80}
	result = append(result, typeOID.FullBytes...)
	result = append(result, 0xa0, 0x80, 0x30, 0x80)
	result = append(result, parts[0].FullBytes...)
	result = append(result, parts[1].FullBytes...)
	result = append(result, 0x30, 0x80)
	result = append(result, parts[2].Bytes...)
	result = append(result, 0, 0)
	result = append(result, parts[3].FullBytes...)
	return append(result, 0, 0, 0, 0, 0, 0)
}

package as2

import (
	"bytes"
	"regexp"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
)

// AS1 (RFC 3335) carries the same signed S/MIME payload and signed MDN as
// AS2, but over email: parties are mail addresses, not AS2 names.
var mailAddress = regexp.MustCompile(`^[A-Za-z0-9._%+-]{1,64}@[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?$`)

func ValidMailAddress(value string) bool { return mailAddress.MatchString(value) }

// SignedReceiptRequested reports whether Disposition-Notification-Options
// asks for exactly the receipt freightctl signs: pkcs7-signature over SHA-256.
func SignedReceiptRequested(options string) bool { return signedSHA256Requested(options) }

// SignMailMDN signs an AS1 "processed" receipt. It is deterministic for one
// message identity (64 lowercase hex): both MIME boundaries derive from it
// and the CMS omits signing time, so rebuilding the receipt for a resent
// message gives the same bytes already held in custody. Only a caller with
// confirmed durable acceptance may publish the result.
func SignMailMDN(expect ExpectedMDN, identity string, certificate, key []byte, now time.Time) (contentType string, body []byte, err error) {
	if _, ok := MessageIDIdentity(expect.OriginalMessageID); !ok || expect.Schema != 1 ||
		!ValidMailAddress(expect.FinalRecipient) || !lowerHexSHA256(expect.ContentMIC) || !lowerHexSHA256(identity) {
		return "", nil, ErrMDN
	}
	report, err := dispositionReport(expect, "freightctl-report-"+identity[:32], "processed",
		"freightctl accepted the verified file into durable custody.")
	if err != nil {
		return "", nil, err
	}
	sig, err := secure.SignAS2DetachedCMSUntimed(report, certificate, key, expect.SignerPin, now)
	if err != nil {
		return "", nil, err
	}
	boundary := "freightctl-as1-" + identity[32:]
	var signed bytes.Buffer
	if err = writeSignedBody(&signed, boundary, report, sig); err != nil {
		return "", nil, err
	}
	return signedContentType(boundary), signed.Bytes(), nil
}

// ReadSignedMailMDN checks a captured AS1 receipt's signature with the pinned
// certificate and returns the Original-Message-ID it acknowledges. It does
// not judge the disposition or MIC: the sender that owns the original
// message does that with VerifyMDNCapture.
func ReadSignedMailMDN(capture, certificate []byte, pin string, now time.Time) (string, error) {
	if len(capture) > MaxMDNCapture || !lowerHexSHA256(pin) {
		return "", ErrSignedMDN
	}
	contentType, body, err := signedCapture(capture)
	if err != nil || len(body) > MaxSignedMDN {
		return "", ErrSignedMDN
	}
	report, signature, err := signedEntityParts(contentType, body, secure.MaxAS2SignedReport)
	if err != nil {
		return "", err
	}
	if err = secure.VerifyAS2ReceiptCMS(report, signature, certificate, pin, now); err != nil {
		return "", err
	}
	fields, err := receiptFields(report)
	if err != nil {
		return "", ErrMDN
	}
	id := one(fields, "Original-Message-Id")
	if _, ok := MessageIDIdentity(id); !ok {
		return "", ErrMDN
	}
	return id, nil
}

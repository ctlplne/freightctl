package as2

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"mime"
	"net/http"
	"regexp"
	"strings"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
)

var ErrReceiveProfile = errors.New("unsupported or ambiguous AS2 receive headers or payload")
var partyPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
var messageIDPattern = regexp.MustCompile(`^[A-Za-z0-9.!#$%&'*+/=?^_` + "`" + `{|}~-]+@[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?$`)
var versionPattern = regexp.MustCompile(`^1\.[0-9]$`)

const ReceiveProfile = "as2-https-authenticated-encrypted-sync-mdn-v1"
const AsyncReceiveProfile = "as2-https-authenticated-encrypted-async-mdn-v1"
const UnsupportedPayloadCode = "unexpected-processing-error"

// ReceiptSigningPolicy bounds use of a previous signing key for work that
// was admitted before rotation. The recorded receipt pin selects the key.
type ReceiptSigningPolicy struct {
	CurrentPin, PreviousPin string
	PreviousUntil           time.Time
}

func (p ReceiptSigningPolicy) Allows(pin string, now time.Time) bool {
	return pin != "" && (pin == p.CurrentPin || (pin == p.PreviousPin && now.Before(p.PreviousUntil)))
}

type ReceiveHeaders struct {
	From, To, MessageID, Date, ContentType, Version       string
	Notify, Options, TransferEncoding, ContentEncoding    string
	Subject, MIMEVersion, FromAddress, ContentDisposition string
	ReceiptURL                                            string `json:",omitempty"`
}

func (h ReceiveHeaders) EnvelopeProfile() secure.AS2EnvelopeProfile {
	_, options, _ := mime.ParseMediaType(h.ContentType)
	if strings.EqualFold(options["smime-type"], "enveloped-data") {
		return secure.AS2EnvelopeAES256CBC
	}
	return ""
}

func ValidParty(value string) bool { return partyPattern.MatchString(value) }

func MessageIDIdentity(value string) (string, bool) {
	if len(value) > 255 {
		return "", false
	}
	if strings.HasPrefix(value, "<") && strings.HasSuffix(value, ">") {
		value = value[1 : len(value)-1]
	}
	return value, messageIDPattern.MatchString(value)
}

// Some AS2 applications emit UTC for the zero-offset Date zone. Preserve the
// exact header for replay and accept only a canonical UTC or GMT instant.
func validAS2Date(value string) bool {
	canonical := canonicalAS2Date(value)
	parsed, err := time.Parse(http.TimeFormat, canonical)
	return err == nil && parsed.Format(http.TimeFormat) == canonical
}

func canonicalAS2Date(value string) string {
	if strings.HasSuffix(value, " UTC") {
		return strings.TrimSuffix(value, " UTC") + " GMT"
	}
	return value
}

// BindingDate uses the database's canonical GMT spelling. The original Date
// remains in ReceiveHeaders and therefore in the exact request hash.
func (h ReceiveHeaders) BindingDate() string { return canonicalAS2Date(h.Date) }

// ReadReceiveHeaders selects the bounded signed receive profile.
// Header identities are selectors; the authenticated CMS signer is authority.
func ReadReceiveHeaders(headers http.Header) (ReceiveHeaders, error) {
	var r ReceiveHeaders
	fields := []struct {
		name     string
		value    *string
		max      int
		required bool
	}{
		{"AS2-From", &r.From, 128, true}, {"AS2-To", &r.To, 128, true},
		{"Message-ID", &r.MessageID, 255, true}, {"Date", &r.Date, 29, true},
		{"Content-Type", &r.ContentType, 512, true}, {"AS2-Version", &r.Version, 3, false},
		{"Disposition-Notification-To", &r.Notify, 512, true}, {"Disposition-Notification-Options", &r.Options, 512, true},
		{"Content-Transfer-Encoding", &r.TransferEncoding, 32, false}, {"Content-Encoding", &r.ContentEncoding, 32, false},
		{"Subject", &r.Subject, 998, false}, {"MIME-Version", &r.MIMEVersion, 8, false},
		{"From", &r.FromAddress, 512, false}, {"Content-Disposition", &r.ContentDisposition, 512, false},
		{"Receipt-Delivery-Option", &r.ReceiptURL, 275, false},
	}
	for _, item := range fields {
		values := headers.Values(item.name)
		if len(values) == 0 && !item.required {
			continue
		}
		if len(values) != 1 || !printedHeader(values[0], item.max) {
			return ReceiveHeaders{}, ErrReceiveProfile
		}
		*item.value = values[0]
	}
	if !ValidParty(r.From) || !ValidParty(r.To) || r.From == r.To ||
		(r.Version != "" && !versionPattern.MatchString(r.Version)) || (r.MIMEVersion != "" && r.MIMEVersion != "1.0") ||
		(r.ReceiptURL != "" && !secure.ValidAS2ReceiptURL(r.ReceiptURL)) || len(headers.Values("Content-Range")) != 0 {
		return ReceiveHeaders{}, ErrReceiveProfile
	}
	_, idOK := MessageIDIdentity(r.MessageID)
	if !validAS2Date(r.Date) || !idOK || !signedSHA256Requested(r.Options) {
		return ReceiveHeaders{}, ErrReceiveProfile
	}
	media, options, err := mime.ParseMediaType(r.ContentType)
	if err != nil || (media != "application/pkcs7-mime" && media != "application/x-pkcs7-mime") ||
		!(strings.EqualFold(options["smime-type"], "authEnveloped-data") || strings.EqualFold(options["smime-type"], "enveloped-data")) ||
		(r.TransferEncoding != "" && !strings.EqualFold(r.TransferEncoding, "binary")) ||
		(r.ContentEncoding != "" && !strings.EqualFold(r.ContentEncoding, "identity")) {
		return ReceiveHeaders{}, ErrReceiveProfile
	}
	return r, nil
}

func printedHeader(value string, max int) bool {
	if len(value) == 0 || len(value) > max {
		return false
	}
	for i := range len(value) {
		if value[i] != '\t' && (value[i] < ' ' || value[i] > '~') {
			return false
		}
	}
	return true
}

func signedSHA256Requested(value string) bool {
	seen := make(map[string]bool, 2)
	for _, p := range strings.Split(strings.ToLower(value), ";") {
		name, raw, found := strings.Cut(p, "=")
		name = strings.TrimSpace(name)
		flag, algorithm, pair := strings.Cut(raw, ",")
		flag, algorithm = strings.TrimSpace(flag), strings.TrimSpace(algorithm)
		if !found || !pair || seen[name] || (flag != "optional" && flag != "required") {
			return false
		}
		switch name {
		case "signed-receipt-protocol":
			if algorithm != "pkcs7-signature" {
				return false
			}
		case "signed-receipt-micalg":
			if !sha256MICAlgorithm(algorithm) {
				return false
			}
		default:
			return false
		}
		seen[name] = true
	}
	return len(seen) == 2
}

// BinaryPayload returns the original signed entity's bytes below its MIME
// headers. The caller keeps the authenticated parent buffer until custody ends.
func BinaryPayload(entity []byte) ([]byte, error) {
	fields, body, err := splitEntity(entity)
	if err != nil || !strings.EqualFold(one(fields, "Content-Transfer-Encoding"), "binary") {
		return nil, ErrReceiveProfile
	}
	media, _, err := mime.ParseMediaType(one(fields, "Content-Type"))
	if err != nil || !strings.Contains(media, "/") || strings.HasPrefix(media, "multipart/") || strings.HasPrefix(media, "message/") {
		return nil, ErrReceiveProfile
	}
	return body, nil
}

// SignProcessedMDN signs a bounded report over the original signed MIME MIC.
// Only a caller with confirmed durable acceptance may publish the result.
func SignProcessedMDN(expect ExpectedMDN, certificate, key []byte, now time.Time, held bool) (contentType string, body []byte, err error) {
	text := "freightctl accepted the verified file into durable custody."
	if held {
		text = "freightctl accepted the verified file into durable custody pending intake checks and release."
	}
	return signDispositionMDN(expect, certificate, key, now, "processed", text)
}

// SignUnsupportedPayloadMDN records a permanent payload format rejection
// after the original signed MIME entity has been authenticated.
func SignUnsupportedPayloadMDN(expect ExpectedMDN, certificate, key []byte, now time.Time) (string, []byte, error) {
	return signDispositionMDN(expect, certificate, key, now, "processed/error: "+UnsupportedPayloadCode,
		"freightctl rejected the authenticated message because its payload format is unsupported.")
}

func signDispositionMDN(expect ExpectedMDN, certificate, key []byte, now time.Time, disposition, text string) (contentType string, body []byte, err error) {
	if _, ok := MessageIDIdentity(expect.OriginalMessageID); !ok || expect.Schema != 1 ||
		!ValidParty(expect.FinalRecipient) || !lowerHexSHA256(expect.ContentMIC) {
		return "", nil, ErrMDN
	}
	report, err := dispositionReport(expect, "freightctl-report-"+secure.NewID(), disposition, text)
	if err != nil {
		return "", nil, err
	}
	sig, err := secure.SignAS2DetachedCMS(report, certificate, key, expect.SignerPin, now)
	if err != nil {
		return "", nil, err
	}
	boundary := "freightctl-as2-" + secure.NewID()
	var signed bytes.Buffer
	if err = writeSignedBody(&signed, boundary, report, sig); err != nil {
		return "", nil, err
	}
	return signedContentType(boundary), signed.Bytes(), nil
}

// dispositionReport is the multipart/report shared by AS2 and AS1 receipts:
// a human line and the machine-readable disposition over the original MIC.
func dispositionReport(expect ExpectedMDN, boundary, disposition, text string) ([]byte, error) {
	mic, err := hex.DecodeString(expect.ContentMIC)
	if err != nil || len(mic) != 32 {
		return nil, ErrMDN
	}
	return []byte(strings.Join([]string{
		fmt.Sprintf("Content-Type: multipart/report; report-type=disposition-notification; boundary=%q", boundary),
		"", "--" + boundary, "Content-Type: text/plain", "", text,
		"--" + boundary, "Content-Type: message/disposition-notification", "Content-Transfer-Encoding: 7bit", "",
		"Final-Recipient: rfc822; " + expect.FinalRecipient,
		"Original-Message-ID: " + expect.OriginalMessageID,
		"Disposition: automatic-action/MDN-sent-automatically; " + disposition,
		"Received-Content-MIC: " + base64.StdEncoding.EncodeToString(mic) + ", sha-256",
		"", "--" + boundary + "--", "",
	}, "\r\n")), nil
}

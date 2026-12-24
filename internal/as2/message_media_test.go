package as2

import (
	"testing"

	secure "github.com/ctlplne/freightctl/internal/crypto"
)

// The label may be missing, but it may not contradict the agreement.
func TestEnvelopeMediaTakesAMissingLabelButNoWrongOne(t *testing.T) {
	const gcm, cbc = secure.AS2EnvelopeProfile(""), secure.AS2EnvelopeAES256CBC
	for _, c := range []struct {
		contentType string
		gcm, cbc    bool
	}{
		{"application/pkcs7-mime; smime-type=authEnveloped-data; name=smime.p7m", true, false},
		{"application/x-pkcs7-mime; smime-type=AUTHENVELOPED-DATA", true, false},
		{"application/pkcs7-mime; smime-type=enveloped-data; name=smime.p7m", false, true},
		{`application/pkcs7-mime; name="smime.p7m"`, true, true}, // OpenSSL 3.0
		{"application/x-pkcs7-mime", true, true},
		{`application/pkcs7-mime; smime-type=""`, false, false},
		{"application/pkcs7-mime; smime-type=signed-data", false, false},
		{"application/pkcs7-mime; smime-type=compressed-data", false, false},
		{"application/pkcs7-mime; smime-type=enveloped-data; smime-type=authEnveloped-data", false, false},
		{"application/pkcs7-mime; smime-type", false, false},
		{"application/pkcs7-signature", false, false},
		{"application/octet-stream; smime-type=authEnveloped-data", false, false},
		{"", false, false},
	} {
		if a, b := EnvelopeMedia(c.contentType, gcm), EnvelopeMedia(c.contentType, cbc); a != c.gcm || b != c.cbc {
			t.Errorf("%q: GCM %v CBC %v, want %v %v", c.contentType, a, b, c.gcm, c.cbc)
		}
	}
}

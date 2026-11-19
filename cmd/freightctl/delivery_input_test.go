package main

import (
	"strings"
	"testing"
)

func TestDeliveryCLIRefusesAmbiguousDestinationAndCredentialControl(t *testing.T) {
	for _, input := range []string{
		`{"directory":"/approved","directory":"/other"}`,
		`{"dav":{"destination":{"address":"127.0.0.1:443","address":"192.0.2.1:443"}}}`,
		`{"dav":{"destination":{"token_reference":"/private/approved","TOKEN_REFERENCE":"/private/other"}}}`,
		`{"dav":{"receiver_contract":{"receipt":"exact-readback","receipt":"business-accepted"}}}`,
		`{"dav":null,"dav":{}}`,
		"{\"directory\":\"/a\xff\"}",
		`null`,
	} {
		if _, err := decodeDeliveryRequest(strings.NewReader(input)); err == nil {
			t.Error("delivery CLI admitted ambiguous or lossy authority-bearing control")
		}
	}
}

func TestDeliveryCLISelectsAnExactPreparedAS2Envelope(t *testing.T) {
	input := `{"file_id":"560c7064-e908-42b7-82a0-b45aa56c7828","as2":{"prepared_id":"ed24fd80-fd2d-429e-9787-dc59b718f66f","preparation_sha256":"ff0123456789abcdff0123456789abcdff0123456789abcdff0123456789abcd","ca_reference":"/private/as2-peer.pem","receipt_signer_certificate_reference":"/private/as2-mdn.der","receipt_signer_certificate_sha256":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}}`
	if _, err := decodeDeliveryRequest(strings.NewReader(input)); err != nil {
		t.Fatal("delivery CLI rejected an exact prepared AS2 selection", err)
	}
}

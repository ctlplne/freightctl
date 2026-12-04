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

func TestDeliveryCLISelectsAnExactJetStreamSubject(t *testing.T) {
	input := `{"file_id":"560c7064-e908-42b7-82a0-b45aa56c7828","filename":"invoices.csv","jetstream":{"destination":{"address":"127.0.0.1:4222","server_name":"nats.example","ca_reference":"/private/nats-ca.pem","ca_sha256":"` + strings.Repeat("a", 64) + `","user":"freightctl","password_reference":"/private/nats.password","password_sha256":"` + strings.Repeat("b", 64) + `"},"stream":"FILES","subject":"files.acme.invoices","receiver_contract":{"schema_version":1,"document_sha256":"` + strings.Repeat("c", 64) + `","acknowledgement":"jetstream-puback","duplicates":"nats-msg-id-window","receipt":"stream-last-by-subject"}}}`
	r, err := decodeDeliveryRequest(strings.NewReader(input))
	if err != nil || r.JetStream == nil || !r.JetStream.Valid() || r.JetStream.Subject != "files.acme.invoices" || r.Directory != "" {
		t.Fatal("delivery CLI did not decode the exact JetStream profile", err)
	}
	for _, bad := range []string{
		`{"jetstream":{"subject":"files.acme","subject":"files.>"}}`,
		`{"jetstream":{"destination":{"password":"inline secret"}}}`,
		`{"jetstream":{"receiver_contract":{"duplicates":"nats-msg-id-window","duplicates":"none"}}}`,
	} {
		if _, err := decodeDeliveryRequest(strings.NewReader(bad)); err == nil {
			t.Error("delivery CLI admitted ambiguous or inline JetStream authority:", bad)
		}
	}
}

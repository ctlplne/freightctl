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

func TestDeliveryCLISelectsAnExactAS1Mailbox(t *testing.T) {
	pin := func(c string) string { return strings.Repeat(c, 64) }
	input := `{"file_id":"560c7064-e908-42b7-82a0-b45aa56c7828","filename":"invoice-850.x12","as1":{"destination":{"address":"127.0.0.1:465","server_name":"mx.partner.example","ca_reference":"/private/partner-ca.pem","ca_sha256":"` + pin("a") + `"},` +
		`"from":"edi@files.example.net","to":"as1@partner.example","signer_certificate_reference":"/private/ours.der","signer_certificate_sha256":"` + pin("b") + `","signer_key_reference":"/private/ours.pkcs8",` +
		`"recipient_certificate_reference":"/private/partner.der","recipient_certificate_sha256":"` + pin("c") + `","receipt_signer_certificate_reference":"/private/partner-receipt.der","receipt_signer_certificate_sha256":"` + pin("d") + `",` +
		`"envelope_profile":"","receipt_directory":"/inbound/edi","receiver_contract":{"schema_version":1,"document_sha256":"` + pin("e") + `","acceptance":"smtp-250-queued","receipt":"signed-mdn-sha256"}}}`
	r, err := decodeDeliveryRequest(strings.NewReader(input))
	if err != nil || r.AS1 == nil || !r.AS1.ValidRequest() || r.AS1.To != "as1@partner.example" || r.Directory != "" {
		t.Fatal("delivery CLI did not decode the exact AS1 profile", err)
	}
	for _, bad := range []string{
		`{"as1":{"to":"as1@partner.example","to":"audit@partner.example"}}`,
		`{"as1":{"signer_key":"-----BEGIN PRIVATE KEY-----"}}`,
		`{"as1":{"receiver_contract":{"receipt":"signed-mdn-sha256","receipt":"unsigned-mdn"}}}`,
	} {
		if _, err := decodeDeliveryRequest(strings.NewReader(bad)); err == nil {
			t.Error("delivery CLI admitted ambiguous or inline AS1 authority:", bad)
		}
	}
}

func TestDeliveryCLISelectsAnExactAS3Upload(t *testing.T) {
	pin := func(c string) string { return strings.Repeat(c, 64) }
	input := `{"file_id":"560c7064-e908-42b7-82a0-b45aa56c7828","filename":"invoice-850.x12","as3":{"destination":{"address":"127.0.0.1:2121","server_name":"ftp.partner.example","mode":"explicit","user":"freightctl-edi",` +
		`"ca_reference":"/private/partner-ca.pem","ca_sha256":"` + pin("a") + `","password_reference":"/private/partner-ftp.password","password_sha256":"` + pin("9") + `"},` +
		`"directory":"/inbox","partner_route":"freightctl","from":"FREIGHTCTL-EDI","to":"ACME-AS3","signer_certificate_reference":"/private/ours.der","signer_certificate_sha256":"` + pin("b") + `","signer_key_reference":"/private/ours.pkcs8",` +
		`"recipient_certificate_reference":"/private/partner.der","recipient_certificate_sha256":"` + pin("c") + `","receipt_signer_certificate_reference":"/private/partner-receipt.der","receipt_signer_certificate_sha256":"` + pin("d") + `",` +
		`"envelope_profile":"","receiver_contract":{"schema_version":1,"document_sha256":"` + pin("e") + `","acceptance":"ftp-226-stored","receipt":"signed-mdn-sha256-pull"}}}`
	r, err := decodeDeliveryRequest(strings.NewReader(input))
	if err != nil || r.AS3 == nil || !r.AS3.ValidRequest() || r.AS3.To != "ACME-AS3" || r.AS3.Directory != "/inbox" || r.Directory != "" {
		t.Fatal("delivery CLI did not decode the exact AS3 profile", err)
	}
	for _, bad := range []string{
		`{"as3":{"to":"ACME-AS3","to":"OTHER-AS3"}}`,
		`{"as3":{"destination":{"password":"inline-secret"}}}`,
		`{"as3":{"receiver_contract":{"receipt":"signed-mdn-sha256-pull","receipt":"unsigned-mdn"}}}`,
	} {
		if _, err := decodeDeliveryRequest(strings.NewReader(bad)); err == nil {
			t.Error("delivery CLI admitted ambiguous or inline AS3 authority:", bad)
		}
	}
}

func TestDeliveryCLISelectsAnExactS3Prefix(t *testing.T) {
	input := `{"file_id":"560c7064-e908-42b7-82a0-b45aa56c7828","filename":"invoices.csv","s3":{"destination":{"address":"127.0.0.1:9000","server_name":"s3.example","ca_reference":"/private/s3-ca.pem","ca_sha256":"` + strings.Repeat("a", 64) + `","region":"us-east-1","bucket":"partner-inbound","access_key_id":"freightctl-acme","secret_key_reference":"/private/s3.secret","secret_key_sha256":"` + strings.Repeat("b", 64) + `"},"prefix":"acme/invoices","receiver_contract":{"schema_version":1,"document_sha256":"` + strings.Repeat("c", 64) + `","visibility":"complete-multipart-upload","overwrite":"if-none-match","duplicates":"key-names-delivery-id","receipt":"metadata-and-full-readback"}}}`
	r, err := decodeDeliveryRequest(strings.NewReader(input))
	if err != nil || r.S3 == nil || !r.S3.Valid() || r.S3.Prefix != "acme/invoices" || r.Directory != "" {
		t.Fatal("delivery CLI did not decode the exact S3 profile", err)
	}
	for _, bad := range []string{
		`{"s3":{"prefix":"acme/invoices","prefix":"other"}}`,
		`{"s3":{"destination":{"secret_key":"inline secret"}}}`,
		`{"s3":{"destination":{"bucket":"partner-inbound","bucket":"other"}}}`,
		`{"s3":{"receiver_contract":{"overwrite":"if-none-match","overwrite":"last-writer-wins"}}}`,
	} {
		if _, err := decodeDeliveryRequest(strings.NewReader(bad)); err == nil {
			t.Error("delivery CLI admitted ambiguous or inline S3 authority:", bad)
		}
	}
}

func TestDeliveryCLISelectsAnExactAzureBlobPrefix(t *testing.T) {
	input := `{"file_id":"560c7064-e908-42b7-82a0-b45aa56c7828","filename":"invoices.csv","azure_blob":{"destination":{"address":"127.0.0.1:10000","server_name":"acct.blob.core.windows.net","ca_reference":"/private/azure-ca.pem","ca_sha256":"` + strings.Repeat("a", 64) + `","account":"acct","container":"partner-inbound","sas_reference":"/private/blob.sas","sas_sha256":"` + strings.Repeat("b", 64) + `"},"prefix":"acme/invoices","receiver_contract":{"schema_version":1,"document_sha256":"` + strings.Repeat("c", 64) + `","visibility":"put-block-list","overwrite":"if-none-match","duplicates":"blob-names-delivery-id","receipt":"metadata-and-full-readback"}}}`
	r, err := decodeDeliveryRequest(strings.NewReader(input))
	if err != nil || r.AzureBlob == nil || !r.AzureBlob.Valid() || r.AzureBlob.Prefix != "acme/invoices" || r.Directory != "" {
		t.Fatal("delivery CLI did not decode the exact Azure Blob profile", err)
	}
	for _, bad := range []string{
		`{"azure_blob":{"prefix":"acme/invoices","prefix":"other"}}`,
		`{"azure_blob":{"destination":{"sas":"sv=x&sig=inline"}}}`,
		`{"azure_blob":{"destination":{"container":"partner-inbound","container":"other"}}}`,
		`{"azure_blob":{"receiver_contract":{"overwrite":"if-none-match","overwrite":"last-writer-wins"}}}`,
	} {
		if _, err := decodeDeliveryRequest(strings.NewReader(bad)); err == nil {
			t.Error("delivery CLI admitted ambiguous or inline Azure Blob authority:", bad)
		}
	}
}

func TestDeliveryCLISelectsAnExactGCSPrefix(t *testing.T) {
	input := `{"file_id":"560c7064-e908-42b7-82a0-b45aa56c7828","filename":"invoices.csv","gcs":{"destination":{"address":"127.0.0.1:4443","server_name":"storage.googleapis.com","ca_reference":"/private/gcs-ca.pem","ca_sha256":"` + strings.Repeat("a", 64) + `","bucket":"partner-inbound","service_account":"freightctl-sender@partner-project.iam.gserviceaccount.com","key_reference":"/private/gcs-key.json","key_sha256":"` + strings.Repeat("b", 64) + `"},"prefix":"acme/invoices","receiver_contract":{"schema_version":1,"document_sha256":"` + strings.Repeat("c", 64) + `","visibility":"resumable-finalize","overwrite":"if-generation-match-0","duplicates":"object-names-delivery-id","receipt":"generation-and-full-readback"}}}`
	r, err := decodeDeliveryRequest(strings.NewReader(input))
	if err != nil || r.GCS == nil || !r.GCS.Valid() || r.GCS.Prefix != "acme/invoices" || r.Directory != "" {
		t.Fatal("delivery CLI did not decode the exact Cloud Storage profile", err)
	}
	for _, bad := range []string{
		`{"gcs":{"prefix":"acme/invoices","prefix":"other"}}`,
		`{"gcs":{"destination":{"private_key":"inline key material"}}}`,
		`{"gcs":{"destination":{"bucket":"partner-inbound","bucket":"other"}}}`,
		`{"gcs":{"receiver_contract":{"overwrite":"if-generation-match-0","overwrite":"last-writer-wins"}}}`,
	} {
		if _, err := decodeDeliveryRequest(strings.NewReader(bad)); err == nil {
			t.Error("delivery CLI admitted ambiguous or inline Cloud Storage authority:", bad)
		}
	}
}

func TestDeliveryCLISelectsAnExactSMBFolder(t *testing.T) {
	input := `{"file_id":"560c7064-e908-42b7-82a0-b45aa56c7828","filename":"invoices.csv","smb":{"destination":{"address":"192.0.2.10:445","server_name":"files.partner.test","share":"inbound","domain":"PARTNER","user":"freightctl-acme","password_reference":"/private/smb-password","password_sha256":"` + strings.Repeat("a", 64) + `"},"folder":"acme/invoices","receiver_contract":{"schema_version":1,"document_sha256":"` + strings.Repeat("c", 64) + `","visibility":"hidden-partial-then-rename","overwrite":"rename-no-replace","duplicates":"file-names-delivery-id","receipt":"full-readback"}}}`
	r, err := decodeDeliveryRequest(strings.NewReader(input))
	if err != nil || r.SMB == nil || !r.SMB.Valid() || r.SMB.Folder != "acme/invoices" || r.Directory != "" {
		t.Fatal("delivery CLI did not decode the exact SMB profile", err)
	}
	for _, bad := range []string{
		`{"smb":{"folder":"acme/invoices","folder":"payroll"}}`,
		`{"smb":{"destination":{"password":"inline secret"}}}`,
		`{"smb":{"destination":{"share":"inbound","share":"admin$"}}}`,
		`{"smb":{"receiver_contract":{"overwrite":"rename-no-replace","overwrite":"replace"}}}`,
	} {
		if _, err := decodeDeliveryRequest(strings.NewReader(bad)); err == nil {
			t.Error("delivery CLI admitted ambiguous or inline SMB authority:", bad)
		}
	}
}

func TestDeliveryCLISelectsAnExactAS4Message(t *testing.T) {
	input := `{"file_id":"560c7064-e908-42b7-82a0-b45aa56c7828","filename":"invoices.csv","as4":{"destination":{"address":"192.0.2.10:8443","server_name":"as4.partner.test","path":"/holodeckb2b/as4","ca_reference":"/private/as4-ca.pem","ca_sha256":"` + strings.Repeat("a", 64) + `"},` +
		`"keys":{"signer_key_reference":"/private/as4-sender.p8","signer_certificate_reference":"/private/as4-sender.der","signer_certificate_sha256":"` + strings.Repeat("b", 64) + `","receiver_certificate_reference":"/private/as4-receiver.der","receiver_certificate_sha256":"` + strings.Repeat("e", 64) + `"},` +
		`"from":{"party_id":"urn:freightctl:acme","role":"Sender"},"to":{"party_id":"urn:partner:receiver","role":"Receiver"},"agreement":"urn:agreement:invoices","service":"Invoices","service_type":"urn:services","action":"Deliver","conversation_id":"invoices-2026-12","payload_mime_type":"text/csv",` +
		`"receiver_contract":{"schema_version":1,"document_sha256":"` + strings.Repeat("c", 64) + `","receipt":"signed-nrr-response","duplicates":"duplicate-elimination","payload":"octet-stream-exact-bytes"}}}`
	r, err := decodeDeliveryRequest(strings.NewReader(input))
	if err != nil || r.AS4 == nil || !r.AS4.Valid() || r.AS4.To.ID != "urn:partner:receiver" || r.Directory != "" {
		t.Fatal("delivery CLI did not decode the exact AS4 profile", err)
	}
	for _, bad := range []string{
		`{"as4":{"action":"Deliver","action":"Cancel"}}`,
		`{"as4":{"keys":{"signer_key":"-----BEGIN PRIVATE KEY"}}}`,
		`{"as4":{"to":{"party_id":"urn:partner:receiver","party_id":"urn:other"}}}`,
		`{"as4":{"message":{"message_id":"m@freightctl.invalid"}}}`,
		`{"as4":{"receiver_contract":{"duplicates":"duplicate-elimination","duplicates":"none"}}}`,
	} {
		if _, err := decodeDeliveryRequest(strings.NewReader(bad)); err == nil {
			t.Error("delivery CLI admitted ambiguous, inline or caller-chosen AS4 authority:", bad)
		}
	}
}

func TestDeliveryCLISelectsAnExactOFTP2Station(t *testing.T) {
	input := `{"file_id":"560c7064-e908-42b7-82a0-b45aa56c7828","filename":"orders.csv","oftp2":{"destination":{"address":"192.0.2.10:6619","server_name":"oftp.partner.test","ca_reference":"/private/oftp-ca.pem","ca_sha256":"` + strings.Repeat("a", 64) + `"},` +
		`"station_code":"O0013FREIGHTCTL","station_password_reference":"/private/oftp-station.password","partner_code":"O0013PARTNER","eerp_certificate_reference":"/private/oftp-eerp.der","eerp_certificate_sha256":"` + strings.Repeat("b", 64) + `",` +
		`"dataset":"ORDERS.CSV","description":"December orders","cipher_suite":4,` +
		`"receiver_contract":{"schema_version":1,"document_sha256":"` + strings.Repeat("c", 64) + `","response":"signed-eerp","duplicates":"virtual-file-identity","payload":"unstructured-exact-octets"}}}`
	r, err := decodeDeliveryRequest(strings.NewReader(input))
	if err != nil || r.OFTP2 == nil || !r.OFTP2.Valid() || r.OFTP2.PartnerCode != "O0013PARTNER" || r.Directory != "" {
		t.Fatal("delivery CLI did not decode the exact OFTP2 profile", err)
	}
	for _, bad := range []string{
		`{"oftp2":{"dataset":"ORDERS.CSV","dataset":"OTHER.CSV"}}`,
		`{"oftp2":{"station_password":"STATION1"}}`,
		`{"oftp2":{"partner_code":"O0013PARTNER","partner_code":"O0013OTHER"}}`,
		`{"oftp2":{"date":"20261204","time":"1530450042"}}`,
		`{"oftp2":{"receiver_contract":{"duplicates":"virtual-file-identity","duplicates":"none"}}}`,
	} {
		if _, err := decodeDeliveryRequest(strings.NewReader(bad)); err == nil {
			t.Error("delivery CLI admitted ambiguous, inline or caller-chosen OFTP2 authority:", bad)
		}
	}
}

func TestDeliveryCLISelectsAnExactPeSITServer(t *testing.T) {
	input := `{"file_id":"560c7064-e908-42b7-82a0-b45aa56c7828","filename":"ledger.bin","pesit":{"destination":{"address":"192.0.2.20:6330","server_name":"waarp.test","ca_reference":"/private/waarp-ca.pem","ca_sha256":"` + strings.Repeat("a", 64) + `"},` +
		`"requester_id":"FREIGHTC","server_id":"WAARP","password_reference":"/private/pesit.password","file_name":"in/ledger.bin","file_type":0,"record_length":4096,` +
		`"receiver_contract":{"schema_version":1,"document_sha256":"` + strings.Repeat("c", 64) + `","confirmation":"ack-trans-end-counts","duplicates":"resend-same-name-same-bytes","payload":"binary-exact-octets"}}}`
	r, err := decodeDeliveryRequest(strings.NewReader(input))
	if err != nil || r.PeSIT == nil || !r.PeSIT.Valid() || r.PeSIT.ServerID != "WAARP" || r.Directory != "" {
		t.Fatal("delivery CLI did not decode the exact PeSIT profile", err)
	}
	for _, bad := range []string{
		`{"pesit":{"file_name":"in/a.bin","file_name":"in/b.bin"}}`,
		`{"pesit":{"password":"Pw.4711z"}}`,
		`{"pesit":{"server_id":"WAARP","server_id":"OTHER"}}`,
		`{"pesit":{"transfer_id":4711,"created":"261217140410"}}`,
		`{"pesit":{"receiver_contract":{"duplicates":"resend-same-name-same-bytes","duplicates":"none"}}}`,
	} {
		if _, err := decodeDeliveryRequest(strings.NewReader(bad)); err == nil {
			t.Error("delivery CLI admitted ambiguous, inline or caller-chosen PeSIT authority:", bad)
		}
	}
}

func TestDeliveryCLISelectsAnExactGraphDrive(t *testing.T) {
	input := `{"file_id":"560c7064-e908-42b7-82a0-b45aa56c7828","filename":"invoices.csv","graph_drive":{"destination":{"address":"192.0.2.30:443","server_name":"graph.microsoft.com",` +
		`"token_address":"192.0.2.31:443","token_server_name":"login.microsoftonline.com","content_address":"192.0.2.32:443","content_server_name":"partner.sharepoint.com",` +
		`"ca_reference":"/private/microsoft-ca.pem","ca_sha256":"` + strings.Repeat("a", 64) + `","tenant_id":"11111111-2222-3333-4444-555555555555",` +
		`"client_id":"66666666-7777-8888-9999-aaaaaaaaaaaa","credential_reference":"/private/graph-app.pem","credential_sha256":"` + strings.Repeat("b", 64) + `","drive_id":"b!partner-drive"},` +
		`"folder":"Shared-Documents/inbound","receiver_contract":{"schema_version":1,"document_sha256":"` + strings.Repeat("c", 64) + `","visibility":"deferred-commit-session",` +
		`"overwrite":"conflict-fail","duplicates":"item-names-delivery-id","receipt":"quickxor-and-full-readback"}}}`
	r, err := decodeDeliveryRequest(strings.NewReader(input))
	if err != nil || r.GraphDrive == nil || !r.GraphDrive.Valid() || r.GraphDrive.Destination.DriveID != "b!partner-drive" || r.Directory != "" {
		t.Fatal("delivery CLI did not decode the exact Microsoft Graph drive profile", err)
	}
	for _, bad := range []string{
		`{"graph_drive":{"folder":"a","folder":"b"}}`,
		`{"graph_drive":{"destination":{"client_secret":"not-by-value"}}}`,
		`{"graph_drive":{"destination":{"drive_id":"b!one","drive_id":"b!two"}}}`,
		`{"graph_drive":{"receiver_contract":{"overwrite":"conflict-fail","overwrite":"replace"}}}`,
	} {
		if _, err := decodeDeliveryRequest(strings.NewReader(bad)); err == nil {
			t.Error("delivery CLI admitted ambiguous or inline Microsoft Graph drive authority:", bad)
		}
	}
}

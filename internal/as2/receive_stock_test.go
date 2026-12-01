package as2

import (
	"net/http"
	"testing"
)

func TestStockAS2IdentifiersAndUTCDate(t *testing.T) {
	const messageID = "<mendelson_opensource_AS2-COMMUN-1796114181701-0@mendelson-b69_freightctl-sender>"
	const date = "Tue, 01 Dec 2026 08:36:22 UTC"
	headers := http.Header{
		"As2-From": {"mendelson-b69"}, "As2-To": {"freightctl-sender"}, "As2-Version": {"1.2"},
		"Message-Id": {messageID}, "Date": {date},
		"Content-Type":                     {"application/pkcs7-mime; smime-type=enveloped-data; name=smime.p7m"},
		"Disposition-Notification-To":      {"https://127.0.0.1:1/unused"},
		"Disposition-Notification-Options": {"signed-receipt-protocol=optional, pkcs7-signature; signed-receipt-micalg=optional, sha-256"},
	}
	got, err := ReadReceiveHeaders(headers)
	if err != nil || got.MessageID != messageID || got.Date != date || got.BindingDate() != "Tue, 01 Dec 2026 08:36:22 GMT" {
		t.Fatal("stock AS2 sender's exact bounded Message-ID and UTC date were refused", err)
	}
	callback := http.Header{
		"As2-From": {"freightctl-sender"}, "As2-To": {"mendelson-b69"},
		"Message-Id": {messageID}, "Date": {date}, "Content-Type": {"multipart/signed; boundary=fixture"},
	}
	if _, err := ReadCallbackHeaders(callback); err != nil {
		t.Fatal("stock AS2 callback's bounded Message-ID and UTC date were refused", err)
	}
	for _, invalid := range []string{"Tue, 01 Dec 2026 08:36:22 PST", "Tue, 01 Dec 2026 08:36:22 UTC ", "Mon, 01 Dec 2026 08:36:22 UTC"} {
		headers.Set("Date", invalid)
		if _, err := ReadReceiveHeaders(headers); err == nil {
			t.Fatal("invalid stock date gained receive authority", invalid)
		}
	}
}

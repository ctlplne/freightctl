package smtpd

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
)

func as1Route() map[string]any {
	pin := strings.Repeat("a", 64)
	return map[string]any{
		"sender": "edi@partner.example", "sender_certificate_reference": "/etc/as1/partner.der", "sender_certificate_sha256": pin,
		"recipient_certificate_reference": "/etc/as1/ours.der", "recipient_certificate_sha256": pin, "recipient_key_reference": "/etc/as1/ours.pkcs8",
		"receipt_signer_certificate_reference": "/etc/as1/receipt.der", "receipt_signer_certificate_sha256": pin,
		"receipt_signer_key_reference": "/etc/as1/receipt.pkcs8",
	}
}

func as1Config(t *testing.T, route map[string]any) string {
	t.Helper()
	b, err := json.Marshal(map[string]any{"schema_version": 1, "domain": "files.example.net",
		"routes": []any{map[string]any{"name": "edi", "directory": "/inbound/edi", "as1": route}}})
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestAS1RouteConfigurationPinsEveryReference(t *testing.T) {
	c, err := ParseConfig(strings.NewReader(as1Config(t, as1Route())))
	if err != nil || c.Routes[0].AS1 == nil || c.Routes[0].AS1.EnvelopeProfile != "" {
		t.Fatal("exact AS1 route refused", err)
	}
	cbc := as1Route()
	cbc["envelope_profile"] = "cms-enveloped-data-aes256-cbc-rsa-oaep-sha256-v1"
	if c, err := ParseConfig(strings.NewReader(as1Config(t, cbc))); err != nil || c.Routes[0].AS1.EnvelopeProfile != secure.AS2EnvelopeAES256CBC {
		t.Fatal("CBC AS1 route refused or mislabeled", err)
	}
	for field, value := range map[string]any{
		"sender": "Partner <edi@partner.example>", "sender_certificate_reference": "relative.der",
		"recipient_key_reference": "/etc/as1/../ours.pkcs8", "receipt_signer_key_reference": "",
		"sender_certificate_sha256": strings.Repeat("A", 64), "recipient_certificate_sha256": "abc",
		"receipt_signer_certificate_sha256": strings.Repeat("a", 63), "envelope_profile": "des-ede3",
		"sender_certificate": "inline value",
	} {
		r := as1Route()
		r[field] = value
		if _, err := ParseConfig(strings.NewReader(as1Config(t, r))); err != ErrConfiguration {
			t.Errorf("AS1 route accepted %s=%v", field, value)
		}
	}
}

// Header checks run before any key material is read, so they are provable
// without certificates. Each must refuse with its own reason.
func TestAS1RefusesHeadersOutsideTheAgreementBeforeDecrypting(t *testing.T) {
	route := &AS1Route{Sender: "edi@partner.example"}
	const ok = "Message-ID: <m1@partner.example>\r\nFrom: EDI <edi@partner.example>\r\n"
	const options = "Disposition-Notification-Options: signed-receipt-protocol=required, pkcs7-signature; signed-receipt-micalg=required, sha-256\r\n"
	const smime = "Content-Type: application/pkcs7-mime; smime-type=authEnveloped-data\r\nContent-Transfer-Encoding: base64\r\n\r\nAAAA\r\n"
	for raw, want := range map[string]string{
		"From: EDI <edi@partner.example>\r\n" + smime:                                   "message_id_required",
		"Message-ID: <m1@partner.example>\r\nFrom: other@partner.example\r\n" + smime:   "as1_sender",
		ok + "Disposition-Notification-To: audit@partner.example\r\n" + options + smime: "as1_receipt_request",
		ok + "Disposition-Notification-To: edi@partner.example\r\n" + smime:             "as1_receipt_request",
		ok + options + smime: "as1_receipt_request",
		ok + "Disposition-Notification-To: edi@partner.example\r\n" + strings.Replace(options, "sha-256", "sha1", 1) + smime:        "as1_receipt_request",
		ok + "Content-Type: application/pkcs7-mime; smime-type=enveloped-data\r\nContent-Transfer-Encoding: base64\r\n\r\nAAAA\r\n": "as1_format",
		ok + "Content-Type: application/pkcs7-mime; smime-type=authEnveloped-data\r\n\r\nAAAA\r\n":                                  "as1_format",
		ok + "Content-Type: multipart/mixed; boundary=x\r\n\r\n--x--\r\n":                                                           "as1_format",
	} {
		if _, r := parseAS1([]byte(raw), "edi", "files.example.net", route, 1<<20, time.Now()); r == nil || r.reason != want {
			got := "accepted"
			if r != nil {
				got = r.reason
			}
			t.Errorf("want %s, got %s for:\n%s", want, got, raw)
		}
	}
	// Reference files that cannot be read are an operator problem: try later.
	route.SenderCertificate, route.RecipientCertificate, route.RecipientKey = "/nonexistent/a.der", "/nonexistent/b.der", "/nonexistent/c.pkcs8"
	// So a 451 here also shows that every check before it passed: smime-type
	// is optional, and a message without it goes on to the envelope itself.
	for _, message := range []string{smime, strings.Replace(smime, "; smime-type=authEnveloped-data", "", 1)} {
		if _, r := parseAS1([]byte(ok+message), "edi", "files.example.net", route, 1<<20, time.Now()); r == nil || r.code != 451 {
			t.Fatal("unreadable certificate material was not a temporary refusal", r)
		}
	}
}

func TestAS1ReconcileCredentialIsAProtectedReference(t *testing.T) {
	base := func(reconcile any) string {
		b, _ := json.Marshal(map[string]any{"schema_version": 1, "domain": "files.example.net", "as1_reconcile": reconcile,
			"routes": []any{map[string]any{"name": "edi", "directory": "/inbound/edi", "as1": as1Route()}}})
		return string(b)
	}
	tenant, partner := "6f1c1a52-0b8e-4c2b-9a51-0c3a5b0d7e11", "0b7b5d0c-2f7a-4c9e-8d6b-1e2f3a4b5c6d"
	if _, err := ParseConfig(strings.NewReader(base(map[string]any{"tenant_id": tenant, "partner_id": partner, "credential_reference": "/etc/freightctl/operator.token"}))); err != nil {
		t.Fatal("valid reconcile credential refused:", err)
	}
	for name, c := range map[string]map[string]any{
		"relative reference": {"tenant_id": tenant, "partner_id": partner, "credential_reference": "operator.token"},
		"dotted reference":   {"tenant_id": tenant, "partner_id": partner, "credential_reference": "/etc/../operator.token"},
		"bad tenant":         {"tenant_id": "tenant", "partner_id": partner, "credential_reference": "/etc/freightctl/operator.token"},
		"missing partner":    {"tenant_id": tenant, "credential_reference": "/etc/freightctl/operator.token"},
		"inline token":       {"tenant_id": tenant, "partner_id": partner, "credential_reference": "/etc/x", "token": strings.Repeat("a", 64)},
	} {
		if _, err := ParseConfig(strings.NewReader(base(c))); err == nil {
			t.Error("admitted:", name)
		}
	}
}

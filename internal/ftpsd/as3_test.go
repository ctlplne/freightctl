package ftpsd

import (
	"errors"
	"strings"
	"testing"
	"time"

	ftp "github.com/fclairamb/ftpserverlib"
)

func as3TestRoute() AS3Route {
	pin := strings.Repeat("a", 64)
	return AS3Route{Name: "acme", Directory: "/inbound/acme", Sender: "ACME-EDI", Recipient: "freightctl",
		SenderCertificate: "/etc/as3/partner.der", SenderCertificateSHA256: pin,
		RecipientCertificate: "/etc/as3/ours.der", RecipientCertificateSHA256: pin, RecipientKey: "/etc/as3/ours.pkcs8",
		ReceiptSignerCertificate: "/etc/as3/receipt.der", ReceiptSignerCertificateSHA256: pin, ReceiptSignerKey: "/etc/as3/receipt.pkcs8"}
}

func TestAS3RoutesPinEveryReferenceAndOwnSeparateFolders(t *testing.T) {
	if !ValidAS3Routes([]AS3Route{as3TestRoute()}) || !ValidAS3Routes(nil) {
		t.Fatal("valid routes refused")
	}
	for name, change := range map[string]func(*AS3Route){
		"route name":         func(r *AS3Route) { r.Name = "Acme" },
		"root folder":        func(r *AS3Route) { r.Directory = "/" },
		"control folder":     func(r *AS3Route) { r.Directory = "/.freightctl/as3" },
		"relative folder":    func(r *AS3Route) { r.Directory = "inbound/acme" },
		"dotted folder":      func(r *AS3Route) { r.Directory = "/inbound/../acme" },
		"spaced AS3 name":    func(r *AS3Route) { r.Sender = "ACME EDI" },
		"quoted AS3 name":    func(r *AS3Route) { r.Recipient = `"freightctl"` },
		"long AS3 name":      func(r *AS3Route) { r.Sender = strings.Repeat("a", 129) },
		"unpinned sender":    func(r *AS3Route) { r.SenderCertificateSHA256 = "" },
		"uppercase pin":      func(r *AS3Route) { r.RecipientCertificateSHA256 = strings.Repeat("A", 64) },
		"relative key":       func(r *AS3Route) { r.RecipientKey = "ours.pkcs8" },
		"unpinned receipt":   func(r *AS3Route) { r.ReceiptSignerCertificateSHA256 = "abc" },
		"unknown envelope":   func(r *AS3Route) { r.EnvelopeProfile = "des-ede3" },
		"missing signer key": func(r *AS3Route) { r.ReceiptSignerKey = "" },
	} {
		r := as3TestRoute()
		change(&r)
		if ValidAS3Routes([]AS3Route{r}) {
			t.Error("admitted:", name)
		}
	}
	second := as3TestRoute()
	second.Name = "other"
	second.Directory = "/inbound/acme/nested"
	if ValidAS3Routes([]AS3Route{as3TestRoute(), second}) {
		t.Fatal("nested route folders admitted")
	}
	second.Name = "acme"
	second.Directory = "/inbound/other"
	if ValidAS3Routes([]AS3Route{as3TestRoute(), second}) {
		t.Fatal("duplicate route name admitted")
	}
	if _, err := LoadAS3Config(strings.NewReader(`{"schema_version":1,"as3_routes":[{"name":"acme","directory":"/inbound/acme","extra":1}]}`)); err == nil {
		t.Fatal("unknown field admitted")
	}
}

func as3Headers(changes map[string]string) string {
	h := [][2]string{{"AS3-From", "ACME-EDI"}, {"AS3-To", "freightctl"}, {"AS3-Version", "1.0"}, {"Message-ID", "<m1@acme.example>"},
		{"Date", "Fri, 04 Dec 2026 06:00:00 +0000"}, {"Disposition-Notification-To", "ftp://edi.acme.example/inbox"},
		{"Disposition-Notification-Options", "signed-receipt-protocol=required, pkcs7-signature; signed-receipt-micalg=required, sha-256"},
		{"Content-Type", `application/pkcs7-mime; smime-type=authenveloped-data; name="smime.p7m"`}}
	var b strings.Builder
	for _, kv := range h {
		v, changed := changes[kv[0]]
		if !changed {
			v = kv[1]
		}
		if v != "-" {
			b.WriteString(kv[0] + ": " + v + "\r\n")
		}
	}
	if extra, ok := changes["+"]; ok {
		b.WriteString(extra)
	}
	return b.String() + "\r\n\x30\x80\x06\x09binary-not-a-real-envelope"
}

// Every check before decryption refuses without reading key material; the
// material references in the test route do not exist, so reaching them
// would answer 451 as3_material_unavailable instead.
func TestAS3RefusesHeadersOutsideTheAgreementBeforeDecrypting(t *testing.T) {
	r := as3TestRoute()
	for name, tc := range map[string]struct {
		changes map[string]string
		reason  string
	}{
		"no Message-ID":           {map[string]string{"Message-ID": "-"}, "as3_message_id"},
		"bare Message-ID":         {map[string]string{"Message-ID": "m1@acme.example"}, "as3_message_id"},
		"two Message-IDs":         {map[string]string{"+": "Message-ID: <m2@acme.example>\r\n"}, "as3_message_id"},
		"other sender":            {map[string]string{"AS3-From": "OTHER"}, "as3_sender"},
		"sender case":             {map[string]string{"AS3-From": "acme-edi"}, "as3_sender"},
		"missing recipient":       {map[string]string{"AS3-To": "-"}, "as3_recipient"},
		"other recipient":         {map[string]string{"AS3-To": "someone-else"}, "as3_recipient"},
		"future version":          {map[string]string{"AS3-Version": "2.0"}, "as3_version"},
		"no Date":                 {map[string]string{"Date": "-"}, "as3_date"},
		"bad Date":                {map[string]string{"Date": "yesterday"}, "as3_date"},
		"SHA-1 receipt":           {map[string]string{"Disposition-Notification-Options": "signed-receipt-protocol=required, pkcs7-signature; signed-receipt-micalg=required, sha1"}, "as3_receipt_request"},
		"unsigned receipt":        {map[string]string{"Disposition-Notification-Options": "-"}, "as3_receipt_request"},
		"options without address": {map[string]string{"Disposition-Notification-To": "-"}, "as3_receipt_request"},
		"mail receipt address":    {map[string]string{"Disposition-Notification-To": "edi@acme.example"}, "as3_receipt_request"},
		"plain attachment":        {map[string]string{"Content-Type": "application/edi-x12"}, "as3_format"},
		"CBC under GCM agreement": {map[string]string{"Content-Type": "application/pkcs7-mime; smime-type=enveloped-data"}, "as3_format"},
		"base64 body":             {map[string]string{"+": "Content-Transfer-Encoding: base64\r\n"}, "as3_format"},
	} {
		_, err := parseAS3([]byte(as3Headers(tc.changes)), &r, 1<<20, time.Now())
		if got := AS3RefusalReason(err); got != tc.reason {
			t.Errorf("%s: refusal %q, want %q", name, got, tc.reason)
		}
		var coded ftp.ReplyCoder
		if !errors.As(err, &coded) || coded.FTPReplyCode() != 550 {
			t.Errorf("%s: a malformed message was not a permanent 550", name)
		}
	}
	// A message within the agreement reaches the pinned material, which is
	// missing here: that is temporary (451), so the partner retries.
	// smime-type is optional, so a message without it gets as far.
	for _, changes := range []map[string]string{nil, {"Content-Type": `application/pkcs7-mime; name="smime.p7m"`}} {
		_, err := parseAS3([]byte(as3Headers(changes)), &r, 1<<20, time.Now())
		var coded ftp.ReplyCoder
		if AS3RefusalReason(err) != "as3_material_unavailable" || !errors.As(err, &coded) || coded.FTPReplyCode() != 451 {
			t.Fatal("unreadable material was not a temporary refusal:", err)
		}
	}
	noReceipt := map[string]string{"Disposition-Notification-To": "-", "Disposition-Notification-Options": "-", "AS3-Version": "-"}
	if _, err := parseAS3([]byte(as3Headers(noReceipt)), &r, 1<<20, time.Now()); AS3RefusalReason(err) != "as3_material_unavailable" {
		t.Fatal("a message without a receipt request or version was refused:", err)
	}
}

func TestAS3RouteFolderAcceptsOnlyWholeMessagesAtItsTop(t *testing.T) {
	routes := []AS3Route{as3TestRoute()}
	// A whole-namespace session sees the route where it is configured; a
	// partner confined to the route folder sees it as "/".
	for root, dir := range map[string]string{"/": "/inbound/acme", "/inbound": "/acme", "/inbound/acme": "/"} {
		views, inside := sessionAS3(routes, root)
		if inside || len(views) != 1 || views[0].dir != dir {
			t.Fatalf("root %s: views %+v inside %v", root, views, inside)
		}
		f := &filesystem{as3: views}
		join := func(name string) string { return strings.TrimSuffix(dir, "/") + name }
		if v := f.as3Route(join("/850.edi")); v == nil || v.dir != dir || f.as3Route(join("/as3-x/850.edi")) != nil {
			t.Fatalf("root %s: route selection differs from the folder's top level", root)
		}
		for _, name := range []string{join("/as3-0123/ready.json"), join("/as3-0123/as3-mdn.mime"), join("/x/y")} {
			if !f.as3Protected(name) {
				t.Errorf("root %s: write admitted inside the route folder: %s", root, name)
			}
		}
		for _, name := range []string{dir, join("/as3-0123"), join("/as3-0123/ready.json")} {
			if !f.as3Owned(name) {
				t.Errorf("root %s: path command admitted on %s", root, name)
			}
		}
	}
	views, _ := sessionAS3(routes, "/")
	f := &filesystem{as3: views}
	if f.as3Route("/inbound/other/850.edi") != nil || f.as3Protected("/inbound/acmex/a") || f.as3Owned("/inbound/acmex") || f.as3Owned("/inbound") {
		t.Fatal("a sibling or parent folder was treated as the route")
	}
	// A session confined inside an output folder may write nothing; one
	// confined elsewhere does not see the route at all.
	if views, inside := sessionAS3(routes, "/inbound/acme/as3-0123"); !inside || len(views) != 0 {
		t.Fatal("a session inside a route folder was not confined")
	}
	if g := (&filesystem{as3Inside: true}); !g.as3Protected("/a") || !g.as3Owned("/a") || g.as3Route("/a") != nil {
		t.Fatal("a confined session could write")
	}
	if views, inside := sessionAS3(routes, "/outbound"); inside || len(views) != 0 {
		t.Fatal("an unrelated session saw the route")
	}
	u := &as3Upload{}
	if _, err := u.WriteAt([]byte("ab"), 0); err != nil {
		t.Fatal(err)
	}
	if _, err := u.WriteAt([]byte("x"), 5); err == nil {
		t.Fatal("out-of-order write admitted")
	}
	if _, err := u.WriteAt(make([]byte, maxAS3Message), 2); AS3RefusalReason(err) != "as3_message_too_big" {
		t.Fatal("message over the memory bound admitted:", err)
	}
}

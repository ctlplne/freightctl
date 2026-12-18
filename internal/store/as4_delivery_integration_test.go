//go:build integration

package store

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
)

// The database refuses every AS4 definition and receipt the Go profile
// refuses, so a writer that skipped the Go checks still cannot persist one.
func TestAS4DefinitionAndReceiptAreExactInTheDatabase(t *testing.T) {
	f := newBrowserFixture(t)
	sum := strings.Repeat("d", 64)
	definition := func(edit func(d, dest, keys, m, contract map[string]any)) string {
		dest := map[string]any{"address": "127.0.0.1:8443", "server_name": "as4.partner.test", "path": "/holodeckb2b/as4",
			"ca_reference": "/private/as4-ca.pem", "ca_sha256": strings.Repeat("a", 64)}
		keys := map[string]any{"signer_key_reference": "/private/as4-sender.p8", "signer_certificate_reference": "/private/as4-sender.der",
			"signer_certificate_sha256": strings.Repeat("b", 64), "receiver_certificate_reference": "/private/as4-receiver.der", "receiver_certificate_sha256": strings.Repeat("e", 64)}
		m := map[string]any{"message_id": "m-1@freightctl.invalid", "timestamp": "2026-12-04T12:00:00.000Z",
			"from": map[string]any{"party_id": "urn:freightctl:acme", "role": "Sender"}, "to": map[string]any{"party_id": "urn:partner:receiver", "role": "Receiver"},
			"agreement": "urn:agreement:invoices", "service": "Invoices", "service_type": "urn:services", "action": "Deliver", "conversation_id": "c-1",
			"payload_content_id": "p-1@freightctl.invalid", "payload_mime_type": "text/csv", "payload_sha256": sum, "payload_size": 20}
		contract := map[string]any{"schema_version": 1, "document_sha256": strings.Repeat("c", 64), "receipt": "signed-nrr-response",
			"duplicates": "duplicate-elimination", "payload": "octet-stream-exact-bytes"}
		d := map[string]any{"schema_version": 12, "namespace_root": "/", "authority_revision": 1, "storage_id": "s", "directory": "", "filename": "invoices.csv",
			"destination": map[string]any{"address": "", "user": "", "host": map[string]any{"Wire": nil, "Fingerprint": ""}, "key_reference": "", "key_fingerprint": ""},
			"source":      map[string]any{"id": "4b0a8c55-0000-4000-8000-000000000001", "size_bytes": 20, "sha256": sum},
			"as4":         map[string]any{"destination": dest, "keys": keys, "message": m, "receiver_contract": contract}}
		if edit != nil {
			edit(d, dest, keys, m, contract)
		}
		b, _ := json.Marshal(d)
		return string(b)
	}
	valid := func(def string) bool {
		var ok bool
		if err := f.db.Pool.QueryRow(f.ctx, `SELECT freightctl_as4_delivery_definition($1::jsonb)`, def).Scan(&ok); err != nil {
			t.Fatal(err)
		}
		return ok
	}
	if !valid(definition(nil)) {
		t.Fatal("the exact definition was refused")
	}
	if !valid(definition(func(_, dest, _, _, _ map[string]any) { dest["address"], dest["server_name"] = "[::1]:8443", "::1" })) ||
		!valid(definition(func(d, _, _, _, _ map[string]any) { d["dispatch_approval_policy"] = map[string]any{} })) {
		t.Fatal("an IPv6 endpoint or an approval policy was refused")
	}
	for name, edit := range map[string]func(d, dest, keys, m, contract map[string]any){
		"schema 11":          func(d, _, _, _, _ map[string]any) { d["schema_version"] = 11 },
		"directory":          func(d, _, _, _, _ map[string]any) { d["directory"] = "/inbox" },
		"trailing dot":       func(d, _, _, _, _ map[string]any) { d["filename"] = "invoices." },
		"extra key":          func(d, _, _, _, _ map[string]any) { d["smb"] = map[string]any{} },
		"ssh destination":    func(d, _, _, _, _ map[string]any) { d["destination"].(map[string]any)["address"] = "127.0.0.1:22" },
		"host name address":  func(_, dest, _, _, _ map[string]any) { dest["address"] = "as4.partner.test:8443" },
		"port zero":          func(_, dest, _, _, _ map[string]any) { dest["address"] = "127.0.0.1:0" },
		"leading zero port":  func(_, dest, _, _, _ map[string]any) { dest["address"] = "127.0.0.1:08443" },
		"upper server name":  func(_, dest, _, _, _ map[string]any) { dest["server_name"] = "AS4.partner.test" },
		"dash label":         func(_, dest, _, _, _ map[string]any) { dest["server_name"] = "-as4.partner.test" },
		"relative path":      func(_, dest, _, _, _ map[string]any) { dest["path"] = "as4" },
		"parent path":        func(_, dest, _, _, _ map[string]any) { dest["path"] = "/a/../as4" },
		"query path":         func(_, dest, _, _, _ map[string]any) { dest["path"] = "/as4?x=1" },
		"trailing path":      func(_, dest, _, _, _ map[string]any) { dest["path"] = "/as4/" },
		"relative CA":        func(_, dest, _, _, _ map[string]any) { dest["ca_reference"] = "ca.pem" },
		"unpinned CA":        func(_, dest, _, _, _ map[string]any) { dest["ca_sha256"] = "" },
		"extra destination":  func(_, dest, _, _, _ map[string]any) { dest["password"] = "x" },
		"dotted key":         func(_, _, k, _, _ map[string]any) { k["signer_key_reference"] = "/private/../k" },
		"key is certificate": func(_, _, k, _, _ map[string]any) { k["signer_key_reference"] = k["signer_certificate_reference"] },
		"unpinned signer":    func(_, _, k, _, _ map[string]any) { k["signer_certificate_sha256"] = "" },
		"unpinned receiver":  func(_, _, k, _, _ map[string]any) { k["receiver_certificate_sha256"] = "" },
		"same pins":          func(_, _, k, _, _ map[string]any) { k["receiver_certificate_sha256"] = k["signer_certificate_sha256"] },
		"inline key":         func(_, _, k, _, _ map[string]any) { k["signer_key"] = "-----BEGIN" },
		"foreign message id": func(_, _, _, m, _ map[string]any) { m["message_id"] = "m-1@example.test" },
		"payload is message": func(_, _, _, m, _ map[string]any) { m["payload_content_id"] = m["message_id"] },
		"loose timestamp":    func(_, _, _, m, _ map[string]any) { m["timestamp"] = "2026-12-04T12:00:00Z" },
		"impossible date":    func(_, _, _, m, _ map[string]any) { m["timestamp"] = "2026-13-40T12:00:00.000Z" },
		"same party": func(_, _, _, m, _ map[string]any) {
			m["to"] = map[string]any{"party_id": "urn:freightctl:acme", "role": "Receiver"}
		},
		"party space": func(_, _, _, m, _ map[string]any) {
			m["from"] = map[string]any{"party_id": "acme corp", "role": "Sender"}
		},
		"extra party key": func(_, _, _, m, _ map[string]any) {
			m["to"] = map[string]any{"party_id": "x", "role": "y", "type": "z"}
		},
		"empty action":        func(_, _, _, m, _ map[string]any) { m["action"] = "" },
		"upper MIME":          func(_, _, _, m, _ map[string]any) { m["payload_mime_type"] = "Text/CSV" },
		"MIME parameter":      func(_, _, _, m, _ map[string]any) { m["payload_mime_type"] = "text/csv; charset=utf-8" },
		"other payload":       func(_, _, _, m, _ map[string]any) { m["payload_sha256"] = strings.Repeat("f", 64) },
		"other size":          func(_, _, _, m, _ map[string]any) { m["payload_size"] = 21 },
		"extra message field": func(_, _, _, m, _ map[string]any) { m["ref_to_message_id"] = "x" },
		"no receipt":          func(_, _, _, _, c map[string]any) { c["receipt"] = "none" },
		"unsigned callback":   func(_, _, _, _, c map[string]any) { c["receipt"] = "unsigned-nrr-callback" },
		"no dedup":            func(_, _, _, _, c map[string]any) { c["duplicates"] = "none" },
		"transformed payload": func(_, _, _, _, c map[string]any) { c["payload"] = "text-canonicalised" },
		"contract 2":          func(_, _, _, _, c map[string]any) { c["schema_version"] = 2 },
		"loose contract hash": func(_, _, _, _, c map[string]any) { c["document_sha256"] = "x" },
	} {
		if valid(definition(edit)) {
			t.Error("admitted:", name)
		}
	}

	raw, _ := hex.DecodeString(sum)
	payloadDigest := base64.StdEncoding.EncodeToString(raw)
	digest := base64.StdEncoding.EncodeToString(make([]byte, 32))
	receiptFor := func(def string, edit func(map[string]any)) bool {
		o := map[string]any{"code": "as4_receipt_verified", "protocol": "as4", "server_name": "as4.partner.test", "path": "/holodeckb2b/as4",
			"message_id": "m-1@freightctl.invalid", "receipt_message_id": "receipt-1@holodeck", "receipt_sha256": strings.Repeat("9", 64),
			"non_repudiation_references": []map[string]string{{"uri": "#freightctl-messaging", "digest": digest}, {"uri": "#freightctl-body", "digest": digest},
				{"uri": "cid:p-1@freightctl.invalid", "digest": payloadDigest}},
			"receiver_certificate_sha256": strings.Repeat("e", 64), "size_bytes": 20, "sha256": sum, "reconciled": false, "business_acceptance": "unknown"}
		if edit != nil {
			edit(o)
		}
		b, _ := json.Marshal(o)
		var ok bool
		if err := f.db.Pool.QueryRow(f.ctx, `SELECT freightctl_as4_receipt($1::jsonb,$2::jsonb)`, def, string(b)).Scan(&ok); err != nil {
			t.Fatal(err)
		}
		return ok
	}
	receipt := func(edit func(map[string]any)) bool { return receiptFor(definition(nil), edit) }
	if !receipt(nil) || !receipt(func(o map[string]any) { o["reconciled"] = true }) {
		t.Fatal("an exact receipt was refused")
	}
	refs := func(edit func([]map[string]string)) func(map[string]any) {
		return func(o map[string]any) { edit(o["non_repudiation_references"].([]map[string]string)) }
	}
	for name, edit := range map[string]func(map[string]any){
		"other message":      func(o map[string]any) { o["message_id"] = "m-2@freightctl.invalid" },
		"receipt is message": func(o map[string]any) { o["receipt_message_id"] = "m-1@freightctl.invalid" },
		"empty receipt id":   func(o map[string]any) { o["receipt_message_id"] = "" },
		"control receipt id": func(o map[string]any) { o["receipt_message_id"] = "r\n1" },
		"other server":       func(o map[string]any) { o["server_name"] = "other.partner.test" },
		"other path":         func(o map[string]any) { o["path"] = "/other" },
		"other receiver pin": func(o map[string]any) { o["receiver_certificate_sha256"] = strings.Repeat("b", 64) },
		"other digest":       func(o map[string]any) { o["sha256"] = strings.Repeat("f", 64) },
		"other size":         func(o map[string]any) { o["size_bytes"] = 21 },
		"loose receipt hash": func(o map[string]any) { o["receipt_sha256"] = "x" },
		"business accepted":  func(o map[string]any) { o["business_acceptance"] = "accepted" },
		"reconciled string":  func(o map[string]any) { o["reconciled"] = "true" },
		"extra field":        func(o map[string]any) { o["note"] = "x" },
		"missing field":      func(o map[string]any) { delete(o, "receipt_sha256") },
		"two references": func(o map[string]any) {
			o["non_repudiation_references"] = o["non_repudiation_references"].([]map[string]string)[:2]
		},
		"other payload ref":   refs(func(r []map[string]string) { r[2]["digest"] = digest }),
		"other attachment":    refs(func(r []map[string]string) { r[2]["uri"] = "cid:p-2@freightctl.invalid" }),
		"reordered refs":      refs(func(r []map[string]string) { r[0]["uri"], r[1]["uri"] = r[1]["uri"], r[0]["uri"] }),
		"short header digest": refs(func(r []map[string]string) { r[0]["digest"] = "AAAA" }),
		"extra ref key":       refs(func(r []map[string]string) { r[1]["transform"] = "x" }),
	} {
		if receipt(edit) {
			t.Error("receipt admitted:", name)
		}
	}

	// Migration 112: the gzip contract. The definition still names the
	// accepted bytes; the receipt must name the signed gzip member, and the
	// signed attachment reference must be that member's digest.
	gz := definition(func(_, _, _, _, c map[string]any) { c["payload"] = "gzip-decompressed-exact-bytes" })
	if !valid(gz) {
		t.Fatal("the gzip contract was refused")
	}
	if valid(definition(func(_, _, _, m, c map[string]any) {
		c["payload"] = "gzip-decompressed-exact-bytes"
		m["compression_type"] = "application/gzip"
	})) ||
		valid(definition(func(_, _, _, _, c map[string]any) { c["payload"] = "zstd-decompressed-exact-bytes" })) {
		t.Fatal("a loose compression definition was admitted")
	}
	member := strings.Repeat("7", 64)
	memberRaw, _ := hex.DecodeString(member)
	memberDigest := base64.StdEncoding.EncodeToString(memberRaw)
	compressed := func(edit func(map[string]any)) func(map[string]any) {
		return func(o map[string]any) {
			o["compressed_sha256"], o["compressed_size_bytes"] = member, 41
			o["non_repudiation_references"].([]map[string]string)[2]["digest"] = memberDigest
			if edit != nil {
				edit(o)
			}
		}
	}
	if !receiptFor(gz, compressed(nil)) {
		t.Fatal("an exact gzip receipt was refused")
	}
	for name, edit := range map[string]func(map[string]any){
		"no member named": func(o map[string]any) {},
		"member not signed": compressed(func(o map[string]any) {
			o["non_repudiation_references"].([]map[string]string)[2]["digest"] = payloadDigest
		}),
		"loose member digest":      compressed(func(o map[string]any) { o["compressed_sha256"] = "x" }),
		"member size string":       compressed(func(o map[string]any) { o["compressed_size_bytes"] = "41" }),
		"member smaller than gzip": compressed(func(o map[string]any) { o["compressed_size_bytes"] = 19 }),
		"other accepted digest":    compressed(func(o map[string]any) { o["sha256"] = strings.Repeat("f", 64) }),
	} {
		if receiptFor(gz, edit) {
			t.Error("gzip receipt admitted:", name)
		}
	}
	if receipt(compressed(nil)) {
		t.Fatal("an exact-bytes delivery admitted a receipt for a compressed member")
	}

	// Migration 114: a pull offer names a channel and a pinned puller
	// instead of an endpoint, never both; its receipt names the channel.
	pullOffer := func(edit func(a, p map[string]any)) string {
		return definition(func(d, _, _, _, _ map[string]any) {
			a := d["as4"].(map[string]any)
			delete(a, "destination")
			p := map[string]any{"mpc": "urn:freightctl:mpc:outbox", "puller_certificate_reference": "/private/as4-puller.der", "puller_certificate_sha256": strings.Repeat("e", 64)}
			a["pull"] = p
			if edit != nil {
				edit(a, p)
			}
		})
	}
	if !valid(pullOffer(nil)) {
		t.Fatal("the exact pull offer was refused")
	}
	for name, edit := range map[string]func(a, p map[string]any){
		"pull and destination": func(a, _ map[string]any) {
			a["destination"] = map[string]any{"address": "127.0.0.1:8443", "server_name": "as4.partner.test", "path": "/as4", "ca_reference": "/private/ca.pem", "ca_sha256": strings.Repeat("a", 64)}
		},
		"loose channel":        func(_, p map[string]any) { p["mpc"] = "a b" },
		"relative puller":      func(_, p map[string]any) { p["puller_certificate_reference"] = "puller.der" },
		"unpinned puller":      func(_, p map[string]any) { p["puller_certificate_sha256"] = "" },
		"puller is our signer": func(_, p map[string]any) { p["puller_certificate_sha256"] = strings.Repeat("b", 64) },
		"puller is our key":    func(_, p map[string]any) { p["puller_certificate_reference"] = "/private/as4-sender.p8" },
		"extra pull key":       func(_, p map[string]any) { p["address"] = "127.0.0.1:1" },
	} {
		if valid(pullOffer(edit)) {
			t.Error("pull offer admitted:", name)
		}
	}
	pulledReceipt := func(edit func(map[string]any)) func(map[string]any) {
		return func(o map[string]any) {
			delete(o, "server_name")
			delete(o, "path")
			o["mpc"] = "urn:freightctl:mpc:outbox"
			if edit != nil {
				edit(o)
			}
		}
	}
	if !receiptFor(pullOffer(nil), pulledReceipt(nil)) {
		t.Fatal("an exact pull receipt was refused")
	}
	for name, edit := range map[string]func(map[string]any){
		"other channel":    pulledReceipt(func(o map[string]any) { o["mpc"] = "urn:freightctl:mpc:other" }),
		"names a server":   pulledReceipt(func(o map[string]any) { o["server_name"] = "as4.partner.test" }),
		"push shape":       func(o map[string]any) {},
		"no channel named": pulledReceipt(func(o map[string]any) { delete(o, "mpc") }),
	} {
		if receiptFor(pullOffer(nil), edit) {
			t.Error("pull receipt admitted:", name)
		}
	}
	if receipt(pulledReceipt(nil)) {
		t.Fatal("a push delivery admitted a receipt naming a channel")
	}

	// Migration 160: a pushed message's receipt may say when the
	// certificate the receiver's HTTPS endpoint presented expires, as a UTC
	// time to the second; a pulled one reached no endpoint of the receiver.
	expiry := func(v any) func(map[string]any) {
		return func(o map[string]any) { o["receiver_certificate_not_after"] = v }
	}
	if !receipt(expiry("2027-03-01T12:00:00Z")) || !receipt(func(o map[string]any) { expiry("2027-03-01T12:00:00Z")(o); o["reconciled"] = true }) ||
		!receiptFor(gz, compressed(expiry("2027-03-01T12:00:00Z"))) {
		t.Fatal("a receipt naming the receiver certificate's expiry was refused")
	}
	for name, edit := range map[string]func(map[string]any){
		"malformed expiry":  expiry("soon"),
		"fractional expiry": expiry("2027-03-01T12:00:00.5Z"),
		"offset expiry":     expiry("2027-03-01T12:00:00+01:00"),
		"numeric expiry":    expiry(1798804800),
		"empty expiry":      expiry(""),
	} {
		if receipt(edit) {
			t.Error("receipt admitted:", name)
		}
	}
	if receiptFor(pullOffer(nil), pulledReceipt(expiry("2027-03-01T12:00:00Z"))) {
		t.Fatal("a pulled message's receipt admitted a receiver certificate expiry")
	}
}

//go:build integration

package store

import (
	"encoding/json"
	"strings"
	"testing"
)

// The database refuses every OFTP2 definition and receipt the Go profile
// refuses, so a writer that skipped the Go checks still cannot persist one.
func TestOFTP2DefinitionAndReceiptAreExactInTheDatabase(t *testing.T) {
	f := newBrowserFixture(t)
	sum := strings.Repeat("d", 64)
	definition := func(edit func(d, a, dest, contract map[string]any)) string {
		dest := map[string]any{"address": "127.0.0.1:6619", "server_name": "oftp.partner.test", "ca_reference": "/private/oftp-ca.pem", "ca_sha256": strings.Repeat("a", 64)}
		contract := map[string]any{"schema_version": 1, "document_sha256": strings.Repeat("c", 64), "response": "signed-eerp",
			"duplicates": "virtual-file-identity", "payload": "unstructured-exact-octets"}
		a := map[string]any{"destination": dest, "station_code": "O0013FREIGHTCTL", "station_password_reference": "/private/oftp-station.password",
			"partner_code": "O0013PARTNER", "eerp_certificate_reference": "/private/oftp-eerp.der", "eerp_certificate_sha256": strings.Repeat("b", 64),
			"dataset": "ORDERS.CSV", "description": "December orders", "cipher_suite": 4, "receiver_contract": contract, "date": "20261204", "time": "1530450042"}
		d := map[string]any{"schema_version": 13, "namespace_root": "/", "authority_revision": 1, "storage_id": "s", "directory": "", "filename": "orders.csv",
			"destination": map[string]any{"address": "", "user": "", "host": map[string]any{"Wire": nil, "Fingerprint": ""}, "key_reference": "", "key_fingerprint": ""},
			"source":      map[string]any{"id": "4b0a8c55-0000-4000-8000-000000000001", "size_bytes": 20, "sha256": sum},
			"oftp2":       a}
		if edit != nil {
			edit(d, a, dest, contract)
		}
		b, _ := json.Marshal(d)
		return string(b)
	}
	valid := func(def string) bool {
		var ok bool
		if err := f.db.Pool.QueryRow(f.ctx, `SELECT freightctl_oftp2_delivery_definition($1::jsonb)`, def).Scan(&ok); err != nil {
			t.Fatal(err)
		}
		return ok
	}
	if !valid(definition(nil)) {
		t.Fatal("the exact definition was refused")
	}
	if !valid(definition(func(_, a, dest, _ map[string]any) {
		dest["address"], a["description"], a["cipher_suite"] = "[::1]:6619", "", 6
	})) ||
		!valid(definition(func(d, _, _, _ map[string]any) { d["dispatch_approval_policy"] = map[string]any{} })) {
		t.Fatal("an IPv6 endpoint, empty description, SHA-512 suite or an approval policy was refused")
	}
	for name, edit := range map[string]func(d, a, dest, contract map[string]any){
		"schema 12":           func(d, _, _, _ map[string]any) { d["schema_version"] = 12 },
		"directory":           func(d, _, _, _ map[string]any) { d["directory"] = "/inbox" },
		"trailing dot":        func(d, _, _, _ map[string]any) { d["filename"] = "orders." },
		"extra key":           func(d, _, _, _ map[string]any) { d["as4"] = map[string]any{} },
		"ssh destination":     func(d, _, _, _ map[string]any) { d["destination"].(map[string]any)["address"] = "127.0.0.1:22" },
		"host name address":   func(_, _, dest, _ map[string]any) { dest["address"] = "oftp.partner.test:6619" },
		"port zero":           func(_, _, dest, _ map[string]any) { dest["address"] = "127.0.0.1:0" },
		"leading zero port":   func(_, _, dest, _ map[string]any) { dest["address"] = "127.0.0.1:06619" },
		"upper server name":   func(_, _, dest, _ map[string]any) { dest["server_name"] = "OFTP.partner.test" },
		"relative CA":         func(_, _, dest, _ map[string]any) { dest["ca_reference"] = "ca.pem" },
		"unpinned CA":         func(_, _, dest, _ map[string]any) { dest["ca_sha256"] = "" },
		"extra destination":   func(_, _, dest, _ map[string]any) { dest["password"] = "x" },
		"inline password":     func(_, a, _, _ map[string]any) { a["station_password"] = "STATION1" },
		"dotted password ref": func(_, a, _, _ map[string]any) { a["station_password_reference"] = "/private/../p" },
		"password is EERP":    func(_, a, _, _ map[string]any) { a["station_password_reference"] = a["eerp_certificate_reference"] },
		"password is CA":      func(_, a, dest, _ map[string]any) { a["station_password_reference"] = dest["ca_reference"] },
		"EERP is CA":          func(_, a, dest, _ map[string]any) { a["eerp_certificate_reference"] = dest["ca_reference"] },
		"unpinned EERP":       func(_, a, _, _ map[string]any) { a["eerp_certificate_sha256"] = "" },
		"EERP pin is CA pin":  func(_, a, dest, _ map[string]any) { a["eerp_certificate_sha256"] = dest["ca_sha256"] },
		"lower-case code":     func(_, a, _, _ map[string]any) { a["partner_code"] = "o0013partner" },
		"code with space":     func(_, a, _, _ map[string]any) { a["station_code"] = "O0013 FREIGHTCTL" },
		"code too long":       func(_, a, _, _ map[string]any) { a["station_code"] = strings.Repeat("A", 26) },
		"same codes":          func(_, a, _, _ map[string]any) { a["partner_code"] = a["station_code"] },
		"dataset too long":    func(_, a, _, _ map[string]any) { a["dataset"] = strings.Repeat("D", 27) },
		"empty dataset":       func(_, a, _, _ map[string]any) { a["dataset"] = "" },
		"description control": func(_, a, _, _ map[string]any) { a["description"] = "a\nb" },
		"description long":    func(_, a, _, _ map[string]any) { a["description"] = strings.Repeat("x", 65) },
		"description number":  func(_, a, _, _ map[string]any) { a["description"] = 7 },
		"SHA-1 suite":         func(_, a, _, _ map[string]any) { a["cipher_suite"] = 2 },
		"string suite":        func(_, a, _, _ map[string]any) { a["cipher_suite"] = "4" },
		"impossible date":     func(_, a, _, _ map[string]any) { a["date"] = "20261340" },
		"February 30":         func(_, a, _, _ map[string]any) { a["date"] = "20260230" },
		"short date":          func(_, a, _, _ map[string]any) { a["date"] = "2026124" },
		"hour 24":             func(_, a, _, _ map[string]any) { a["time"] = "2430450042" },
		"minute 60":           func(_, a, _, _ map[string]any) { a["time"] = "1560450042" },
		"short time":          func(_, a, _, _ map[string]any) { a["time"] = "153045" },
		"unminted":            func(_, a, _, _ map[string]any) { delete(a, "time") },
		"extra oftp2 key":     func(_, a, _, _ map[string]any) { a["restart"] = 0 },
		"unsigned response":   func(_, _, _, c map[string]any) { c["response"] = "eerp" },
		"no duplicates":       func(_, _, _, c map[string]any) { c["duplicates"] = "none" },
		"transformed":         func(_, _, _, c map[string]any) { c["payload"] = "text" },
		"contract 2":          func(_, _, _, c map[string]any) { c["schema_version"] = 2 },
		"loose contract hash": func(_, _, _, c map[string]any) { c["document_sha256"] = "x" },
	} {
		if valid(definition(edit)) {
			t.Error("admitted:", name)
		}
	}

	receipt := func(def string, edit func(map[string]any)) bool {
		o := map[string]any{"code": "oftp2_eerp_verified", "protocol": "oftp2", "server_name": "oftp.partner.test", "station_code": "O0013FREIGHTCTL",
			"partner_code": "O0013PARTNER", "dataset": "ORDERS.CSV", "date": "20261204", "time": "1530450042", "cipher_suite": 4, "file_hash": sum,
			"eerp_sha256": strings.Repeat("9", 64), "eerp_certificate_sha256": strings.Repeat("b", 64), "size_bytes": 20, "sha256": sum,
			"held_before_resend": false, "reconciled": false, "business_acceptance": "unknown"}
		if edit != nil {
			edit(o)
		}
		b, _ := json.Marshal(o)
		var ok bool
		if err := f.db.Pool.QueryRow(f.ctx, `SELECT freightctl_oftp2_receipt($1::jsonb,$2::jsonb)`, def, string(b)).Scan(&ok); err != nil {
			t.Fatal(err)
		}
		return ok
	}
	sha512 := definition(func(_, a, _, _ map[string]any) { a["cipher_suite"] = 6 })
	if !receipt(definition(nil), nil) || !receipt(definition(nil), func(o map[string]any) { o["reconciled"], o["held_before_resend"] = true, true }) ||
		!receipt(sha512, func(o map[string]any) { o["cipher_suite"], o["file_hash"] = 6, strings.Repeat("5", 128) }) {
		t.Fatal("an exact receipt was refused")
	}
	for name, edit := range map[string]func(map[string]any){
		"other time":           func(o map[string]any) { o["time"] = "1530450043" },
		"other date":           func(o map[string]any) { o["date"] = "20261205" },
		"other dataset":        func(o map[string]any) { o["dataset"] = "OTHER.CSV" },
		"swapped codes":        func(o map[string]any) { o["station_code"], o["partner_code"] = o["partner_code"], o["station_code"] },
		"other server":         func(o map[string]any) { o["server_name"] = "other.partner.test" },
		"other EERP pin":       func(o map[string]any) { o["eerp_certificate_sha256"] = strings.Repeat("a", 64) },
		"other suite":          func(o map[string]any) { o["cipher_suite"] = 6 },
		"hash of other octets": func(o map[string]any) { o["file_hash"] = strings.Repeat("f", 64) },
		"other digest":         func(o map[string]any) { o["sha256"] = strings.Repeat("f", 64) },
		"other size":           func(o map[string]any) { o["size_bytes"] = 21 },
		"loose EERP hash":      func(o map[string]any) { o["eerp_sha256"] = "x" },
		"held without resend":  func(o map[string]any) { o["held_before_resend"] = true },
		"business accepted":    func(o map[string]any) { o["business_acceptance"] = "accepted" },
		"reconciled string":    func(o map[string]any) { o["reconciled"] = "true" },
		"extra field":          func(o map[string]any) { o["note"] = "x" },
		"missing field":        func(o map[string]any) { delete(o, "eerp_sha256") },
		"other protocol code":  func(o map[string]any) { o["code"] = "as4_receipt_verified" },
		"SHA-256 for SHA-512":  func(o map[string]any) {},
		"short SHA-512 hash":   func(o map[string]any) { o["cipher_suite"], o["file_hash"] = 6, strings.Repeat("5", 64) },
	} {
		def := definition(nil)
		if strings.HasPrefix(name, "SHA-256 for") || strings.HasPrefix(name, "short SHA-512") {
			def = sha512
			if name == "SHA-256 for SHA-512" {
				edit = func(o map[string]any) { o["cipher_suite"] = 6 }
			}
		}
		if receipt(def, edit) {
			t.Error("receipt admitted:", name)
		}
	}

	// Migration 162: the receipt may say when the partner's TLS certificate,
	// as the sending session saw it, expires, as a UTC time to the second.
	expiry := func(v any) func(map[string]any) {
		return func(o map[string]any) { o["receiver_certificate_not_after"] = v }
	}
	if !receipt(definition(nil), expiry("2027-03-01T12:00:00Z")) ||
		!receipt(sha512, func(o map[string]any) {
			o["cipher_suite"], o["file_hash"] = 6, strings.Repeat("5", 128)
			expiry("2027-03-01T12:00:00Z")(o)
		}) {
		t.Fatal("a receipt naming the partner certificate's expiry was refused")
	}
	for name, v := range map[string]any{"malformed": "soon", "fractional": "2027-03-01T12:00:00.5Z", "offset": "2027-03-01T13:00:00+01:00",
		"numeric": 1798804800, "empty": ""} {
		if receipt(definition(nil), expiry(v)) {
			t.Error("receipt admitted a certificate expiry:", name)
		}
	}
}

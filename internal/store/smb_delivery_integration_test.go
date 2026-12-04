//go:build integration

package store

import (
	"encoding/json"
	"strings"
	"testing"
)

// The database refuses every SMB definition and receipt the Go profile
// refuses, so a writer that skipped the Go checks still cannot persist one.
func TestSMBDefinitionAndReceiptAreExactInTheDatabase(t *testing.T) {
	f := newBrowserFixture(t)
	delivery := "4b0a8c55-0000-4000-8000-000000000001"
	definition := func(edit func(d, smb, dest, contract map[string]any)) string {
		dest := map[string]any{"address": "127.0.0.1:445", "server_name": "files.partner.test", "share": "inbound", "domain": "PARTNER", "user": "freightctl-acme",
			"password_reference": "/private/smb-password", "password_sha256": strings.Repeat("a", 64)}
		contract := map[string]any{"schema_version": 1, "document_sha256": strings.Repeat("c", 64), "visibility": "hidden-partial-then-rename", "overwrite": "rename-no-replace",
			"duplicates": "file-names-delivery-id", "receipt": "full-readback"}
		smb := map[string]any{"destination": dest, "folder": "acme/invoices", "receiver_contract": contract}
		d := map[string]any{"schema_version": 11, "namespace_root": "/", "authority_revision": 1, "storage_id": "s", "directory": "", "filename": "invoices.csv",
			"destination": map[string]any{"address": "", "user": "", "host": map[string]any{"Wire": nil, "Fingerprint": ""}, "key_reference": "", "key_fingerprint": ""},
			"source":      map[string]any{"id": delivery, "size_bytes": 20, "sha256": strings.Repeat("d", 64)}, "smb": smb}
		if edit != nil {
			edit(d, smb, dest, contract)
		}
		b, _ := json.Marshal(d)
		return string(b)
	}
	valid := func(def string) bool {
		var ok bool
		if err := f.db.Pool.QueryRow(f.ctx, `SELECT freightctl_smb_delivery_definition($1::jsonb)`, def).Scan(&ok); err != nil {
			t.Fatal(err)
		}
		return ok
	}
	if !valid(definition(nil)) {
		t.Fatal("the exact definition was refused")
	}
	if !valid(definition(func(_, s, _, _ map[string]any) { s["folder"] = "" })) || !valid(definition(func(_, s, _, _ map[string]any) { s["folder"] = "Ünïcødé – in" })) ||
		!valid(definition(func(_, _, dest, _ map[string]any) { dest["domain"] = "" })) {
		t.Fatal("a root folder, Unicode folder or empty domain was refused")
	}
	for name, edit := range map[string]func(d, smb, dest, contract map[string]any){
		"schema 10":         func(d, _, _, _ map[string]any) { d["schema_version"] = 10 },
		"directory":         func(d, _, _, _ map[string]any) { d["directory"] = "/inbox" },
		"device filename":   func(d, _, _, _ map[string]any) { d["filename"] = "CON.csv" },
		"lpt filename":      func(d, _, _, _ map[string]any) { d["filename"] = "lpt1" },
		"trailing dot":      func(d, _, _, _ map[string]any) { d["filename"] = "invoices." },
		"extra key":         func(d, _, _, _ map[string]any) { d["gcs"] = map[string]any{} },
		"leading slash":     func(_, s, _, _ map[string]any) { s["folder"] = "/acme" },
		"parent folder":     func(_, s, _, _ map[string]any) { s["folder"] = "acme/../x" },
		"empty component":   func(_, s, _, _ map[string]any) { s["folder"] = "acme//x" },
		"trailing slash":    func(_, s, _, _ map[string]any) { s["folder"] = "acme/" },
		"backslash":         func(_, s, _, _ map[string]any) { s["folder"] = `acme\x` },
		"device folder":     func(_, s, _, _ map[string]any) { s["folder"] = "acme/Aux.tar" },
		"control folder":    func(_, s, _, _ map[string]any) { s["folder"] = "a\tb" },
		"leading space":     func(_, s, _, _ map[string]any) { s["folder"] = " a" },
		"deep folder":       func(_, s, _, _ map[string]any) { s["folder"] = strings.Repeat("a/", 16) + "a" },
		"long component":    func(_, s, _, _ map[string]any) { s["folder"] = strings.Repeat("x", 256) },
		"wide component":    func(_, s, _, _ map[string]any) { s["folder"] = strings.Repeat("😀", 128) },
		"folder number":     func(_, s, _, _ map[string]any) { s["folder"] = 1 },
		"host name address": func(_, _, dest, _ map[string]any) { dest["address"] = "files.partner.test:445" },
		"port zero":         func(_, _, dest, _ map[string]any) { dest["address"] = "127.0.0.1:0" },
		"leading zero port": func(_, _, dest, _ map[string]any) { dest["address"] = "127.0.0.1:0445" },
		"IP server name":    func(_, _, dest, _ map[string]any) { dest["server_name"] = "127.0.0.1" },
		"upper server name": func(_, _, dest, _ map[string]any) { dest["server_name"] = "Files.partner.test" },
		"IPC share":         func(_, _, dest, _ map[string]any) { dest["share"] = "IPC$" },
		"share slash":       func(_, _, dest, _ map[string]any) { dest["share"] = "a/b" },
		"domain space":      func(_, _, dest, _ map[string]any) { dest["domain"] = "A B" },
		"user with domain":  func(_, _, dest, _ map[string]any) { dest["user"] = `PARTNER\acme` },
		"relative password": func(_, _, dest, _ map[string]any) { dest["password_reference"] = "smb-password" },
		"dotted password":   func(_, _, dest, _ map[string]any) { dest["password_reference"] = "/a/../p" },
		"unpinned password": func(_, _, dest, _ map[string]any) { dest["password_sha256"] = "" },
		"extra destination": func(_, _, dest, _ map[string]any) { dest["password"] = "x" },
		"visible upload":    func(_, _, _, c map[string]any) { c["visibility"] = "direct-write" },
		"overwrite":         func(_, _, _, c map[string]any) { c["overwrite"] = "replace" },
		"duplicates":        func(_, _, _, c map[string]any) { c["duplicates"] = "receiver-deduplicates-delivery-id" },
		"receipt":           func(_, _, _, c map[string]any) { c["receipt"] = "size" },
		"contract 2":        func(_, _, _, c map[string]any) { c["schema_version"] = 2 },
	} {
		if valid(definition(edit)) {
			t.Error("admitted:", name)
		}
	}

	receipt := func(edit func(map[string]any)) bool {
		o := map[string]any{"code": "smb_file_integrity_observed", "protocol": "smb", "server_name": "files.partner.test", "share": "inbound",
			"path": "acme/invoices/" + delivery + "-invoices.csv", "size_bytes": 20, "sha256": strings.Repeat("d", 64), "dialect": "3.1.1", "encrypted": true,
			"rename_acknowledged": true, "readback_matched": true, "reconciled": false, "business_acceptance": "unknown"}
		if edit != nil {
			edit(o)
		}
		b, _ := json.Marshal(o)
		var ok bool
		if err := f.db.Pool.QueryRow(f.ctx, `SELECT freightctl_smb_receipt($1::jsonb,$2::uuid,$3::jsonb)`, definition(nil), delivery, string(b)).Scan(&ok); err != nil {
			t.Fatal(err)
		}
		return ok
	}
	if !receipt(nil) || !receipt(func(o map[string]any) { o["reconciled"], o["rename_acknowledged"] = true, false }) {
		t.Fatal("an exact receipt was refused")
	}
	for name, edit := range map[string]func(map[string]any){
		"reconciled claims rename": func(o map[string]any) { o["reconciled"] = true },
		"no rename answer":         func(o map[string]any) { o["rename_acknowledged"] = false },
		"other path":               func(o map[string]any) { o["path"] = delivery + "-invoices.csv" },
		"other share":              func(o map[string]any) { o["share"] = "other" },
		"other server":             func(o map[string]any) { o["server_name"] = "other.partner.test" },
		"other digest":             func(o map[string]any) { o["sha256"] = strings.Repeat("e", 64) },
		"other size":               func(o map[string]any) { o["size_bytes"] = 21 },
		"plaintext":                func(o map[string]any) { o["encrypted"] = false },
		"older dialect":            func(o map[string]any) { o["dialect"] = "3.0.2" },
		"no readback":              func(o map[string]any) { o["readback_matched"] = false },
		"business accepted":        func(o map[string]any) { o["business_acceptance"] = "accepted" },
		"extra field":              func(o map[string]any) { o["note"] = "x" },
		"missing field":            func(o map[string]any) { delete(o, "dialect") },
	} {
		if receipt(edit) {
			t.Error("receipt admitted:", name)
		}
	}
	// The root folder puts the file at the share root, with no leading "/".
	var path string
	if err := f.db.Pool.QueryRow(f.ctx, `SELECT freightctl_smb_final_path($1::jsonb,$2::uuid)`, definition(func(_, s, _, _ map[string]any) { s["folder"] = "" }), delivery).Scan(&path); err != nil || path != delivery+"-invoices.csv" {
		t.Fatal(path, err)
	}
}

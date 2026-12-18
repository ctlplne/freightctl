package store

import (
	"strings"
	"testing"
)

// The browser shows the same folder name before an account is made
// (web/tests/account-templates.test.mjs holds the same table).
func TestHomeFolderNameTable(t *testing.T) {
	for label, want := range map[string]string{
		"Dana Supplier (EU)":      "dana-supplier-eu",
		"  Acme -- Logistics  ":   "acme-logistics",
		"Ünïcödé Straße":          "unicode-stra-e",
		"Q4 2026 / Invoices":      "q4-2026-invoices",
		"!!!":                     "",
		"freightctl":              "",
		strings.Repeat("ab-", 40): strings.TrimSuffix(strings.Repeat("ab-", 22)[:64], "-"),
	} {
		got, ok := HomeFolderName(label)
		if got != want || ok != (want != "") {
			t.Errorf("HomeFolderName(%q) = %q, %v; want %q", label, got, ok, want)
		}
	}
}

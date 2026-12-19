//go:build integration

package store

import (
	"slices"
	"testing"
)

// TestEveryTenantTableIsRecheckedForRowSecurity: every transaction first
// locks the tables in domainTables and confirms each still forces row-level
// security under an owner that is not the runtime role. Think of a guard who
// checks every door is locked before letting anyone in: a door missing from
// the guard's list could be left open without anyone noticing. So every
// public table that holds tenant rows (a tenant_id column) must be on the
// list, in a database migrated from nothing.
func TestEveryTenantTableIsRecheckedForRowSecurity(t *testing.T) {
	ctx, adminPath, _, passwordPath := migrationDatabase(t)
	if err := Migrate(ctx, adminPath, passwordPath); err != nil {
		t.Fatal(err)
	}
	admin, err := connect(ctx, adminPath)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	rows, err := admin.Query(ctx, `SELECT c.relname FROM pg_class c JOIN pg_attribute a ON a.attrelid=c.oid
		WHERE c.relnamespace='public'::regnamespace AND c.relkind IN ('r','p') AND a.attname='tenant_id' AND NOT a.attisdropped ORDER BY 1`)
	if err != nil {
		t.Fatal(err)
	}
	var missing []string
	tables := 0
	for rows.Next() {
		var name string
		if err = rows.Scan(&name); err != nil {
			t.Fatal(err)
		}
		tables++
		if !slices.Contains(domainTables, name) {
			missing = append(missing, name)
		}
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		t.Fatal(err)
	}
	if len(missing) != 0 {
		t.Fatalf("tables with tenant rows that the runtime does not recheck for row-level security: %v", missing)
	}
	var unprotected []string
	rows, err = admin.Query(ctx, `SELECT n FROM unnest($1::text[]) n WHERE NOT EXISTS(SELECT 1 FROM pg_class c
		WHERE c.relnamespace='public'::regnamespace AND c.relname=n AND c.relrowsecurity AND c.relforcerowsecurity)`, domainTables)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var name string
		if err = rows.Scan(&name); err != nil {
			t.Fatal(err)
		}
		unprotected = append(unprotected, name)
	}
	rows.Close()
	if err = rows.Err(); err != nil || len(unprotected) != 0 {
		t.Fatalf("listed tables without forced row-level security: %v %v", unprotected, err)
	}
	t.Logf("all %d tables with tenant rows are rechecked for forced row-level security at every transaction", tables)
}

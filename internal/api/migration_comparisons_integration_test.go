//go:build integration

package api

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
)

// An account reads the comparisons recorded for its own wave over HTTPS,
// newest first in pages, and one comparison with the files it found
// different in report order, a page at a time. Bad paging is refused by
// name, and another account sees neither the comparisons nor the
// differences.
func TestMigrationComparisonsOverHTTPS(t *testing.T) {
	service, scope, credential, server := browserAPI(t, time.Minute)
	ctx := context.Background()
	cookie, _ := loginBrowser(t, server, scope, credential)
	prefix := "/v1/tenants/" + scope.Tenant + "/partners/" + scope.Partner
	manifest := strings.Repeat("1", 64)
	wave, err := service.DB.RecordMigrationWave(ctx, scope, store.MigrationWave{ID: secure.NewID(), SourceAddress: "127.0.0.1:2022", SourceUser: "acme",
		SourceHost: "SHA256:" + strings.Repeat("Q", 43), SourceRoot: "/", Target: "/migrated/acme", ManifestSHA256: manifest, Copied: 4, Bytes: 40})
	if err != nil {
		t.Fatal(err)
	}
	at := time.Now().UTC().Truncate(time.Second)
	differences := []store.MigrationDifference{
		{Path: "gone.csv", Status: "gone_from_source", Copied: strings.Repeat("c", 64)},
		{Path: "new.csv", Status: "new_at_source"},
		{Path: "reports/a.csv", Status: "source_changed", Source: strings.Repeat("b", 64), Copied: strings.Repeat("c", 64)},
	}
	check, _, err := service.DB.RecordMigrationComparison(ctx, scope, manifest, store.MigrationComparison{Wave: wave.ID, Purpose: "check",
		ReportSHA256: strings.Repeat("a", 64), Identical: 2, SourceChanged: 1, NewAtSource: 1, GoneFromSource: 1, CheckedAt: at}, differences)
	if err != nil {
		t.Fatal(err)
	}
	final, _, err := service.DB.RecordMigrationComparison(ctx, scope, manifest, store.MigrationComparison{Wave: wave.ID, Purpose: "cut_over",
		ReportSHA256: strings.Repeat("d", 64), Identical: 4, CheckedAt: at.Add(time.Minute)}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = service.DB.CutOverMigrationWave(ctx, scope, wave.ID, final.ReportSHA256); err != nil {
		t.Fatal(err)
	}

	base := prefix + "/migration-waves/" + wave.ID + "/comparisons"
	var page store.MigrationComparisonPage
	decode := func(raw []byte) error {
		page = store.MigrationComparisonPage{}
		return json.Unmarshal(raw, &page)
	}
	_, raw := browserRequest(t, server, "GET", base, cookie, nil, "", 200)
	if decode(raw) != nil || len(page.Comparisons) != 2 || page.Next != "" || page.Comparisons[0].ID != final.ID || page.Comparisons[1].ID != check.ID ||
		page.Comparisons[1].Purpose != "check" || page.Comparisons[1].SourceChanged != 1 || page.Comparisons[1].GoneFromSource != 1 || !page.Comparisons[1].CheckedAt.Equal(at) {
		t.Fatal("comparisons", string(raw))
	}
	_, raw = browserRequest(t, server, "GET", base+"?limit=1", cookie, nil, "", 200)
	if decode(raw) != nil || len(page.Comparisons) != 1 || page.Comparisons[0].ID != final.ID || page.Next != final.ID {
		t.Fatal("first page", string(raw))
	}
	_, raw = browserRequest(t, server, "GET", base+"?limit=1&after="+page.Next, cookie, nil, "", 200)
	if decode(raw) != nil || len(page.Comparisons) != 1 || page.Comparisons[0].ID != check.ID || page.Next != "" {
		t.Fatal("second page", string(raw))
	}

	var detail store.MigrationComparisonDetail
	read := func(query string) {
		t.Helper()
		detail = store.MigrationComparisonDetail{}
		if _, raw := browserRequest(t, server, "GET", base+"/"+check.ID+query, cookie, nil, "", 200); json.Unmarshal(raw, &detail) != nil {
			t.Fatal("detail", query, string(raw))
		}
	}
	read("")
	if detail.Comparison.ID != check.ID || len(detail.Differences) != 3 || detail.Next != 0 || detail.Differences[2] != (store.MigrationDifference{Ordinal: 3,
		Path: "reports/a.csv", Status: "source_changed", Source: strings.Repeat("b", 64), Copied: strings.Repeat("c", 64)}) {
		t.Fatalf("all differences %+v", detail)
	}
	read("?limit=2")
	if len(detail.Differences) != 2 || detail.Differences[1].Path != "new.csv" || detail.Next != 2 {
		t.Fatalf("first differences %+v", detail)
	}
	read("?limit=2&after=2")
	if len(detail.Differences) != 1 || detail.Differences[0].Ordinal != 3 || detail.Next != 0 {
		t.Fatalf("last differences %+v", detail)
	}
	read("?after=3")
	if len(detail.Differences) != 0 || detail.Next != 0 {
		t.Fatalf("after the last difference %+v", detail)
	}

	for _, query := range []string{"?limit=0", "?limit=101", "?limit=x", "?after=" + secure.NewID(), "?after=" + check.ID + "x"} {
		if _, body := browserRequest(t, server, "GET", base+query, cookie, nil, "", 400); !strings.Contains(string(body), "invalid_migration_comparison") {
			t.Fatal(query, string(body))
		}
	}
	for _, query := range []string{"?limit=0", "?limit=501", "?limit=x", "?after=-1", "?after=4", "?after=x"} {
		if _, body := browserRequest(t, server, "GET", base+"/"+check.ID+query, cookie, nil, "", 400); !strings.Contains(string(body), "invalid_migration_comparison") {
			t.Fatal(query, string(body))
		}
	}
	browserRequest(t, server, "GET", prefix+"/migration-waves/"+secure.NewID()+"/comparisons", cookie, nil, "", 404)
	browserRequest(t, server, "GET", base+"/"+secure.NewID(), cookie, nil, "", 404)

	// Another account of the same partner sees neither.
	tokenPath := filepath.Join(t.TempDir(), "other")
	if err = secure.WriteToken(tokenPath); err != nil {
		t.Fatal(err)
	}
	token, err := secure.ReadSecret(tokenPath, 64)
	if err != nil {
		t.Fatal(err)
	}
	defer token.Close()
	if _, err = service.DB.ChangeAccount(ctx, scope, "comparison-other", store.AccountCommand{Operation: "create", ID: secure.NewID(), CredentialHash: secure.Digest(token.Bytes),
		Policy: &store.AccountPolicy{Label: "Other", Root: "/", Permissions: []string{"read", "list", "write"}}}); err != nil {
		t.Fatal(err)
	}
	other := map[string]string{"Authorization": "Bearer " + string(token.Bytes)}
	browserRequest(t, server, "GET", base, nil, other, "", 404)
	browserRequest(t, server, "GET", base+"/"+check.ID, nil, other, "", 404)
}

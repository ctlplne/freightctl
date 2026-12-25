//go:build integration

package api

import (
	"context"
	"encoding/json"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
)

// An account reads its own migration waves over HTTPS, newest first in
// pages, each with its state (copied, cut over, rolled back) and digests,
// and one wave by ID. Bad paging is refused by name, and another account
// sees none of them.
func TestMigrationWavesOverHTTPS(t *testing.T) {
	service, scope, credential, server := browserAPI(t, time.Minute)
	ctx := context.Background()
	cookie, _ := loginBrowser(t, server, scope, credential)
	prefix := "/v1/tenants/" + scope.Tenant + "/partners/" + scope.Partner
	host := "SHA256:" + strings.Repeat("Q", 43)
	var ids []string
	servers := []string{"127.0.0.1:2022", "[2001:db8::7]:22", "old-sftp.partner.example:22"}
	for i, user := range []string{"acme", "globex", "initech"} {
		w, err := service.DB.RecordMigrationWave(ctx, scope, store.MigrationWave{ID: secure.NewID(), SourceAddress: servers[i], SourceUser: user, SourceHost: host,
			SourceRoot: "/", Target: "/migrated/" + user, ManifestSHA256: strings.Repeat(strconv.Itoa(i+1), 64), Copied: i + 2, Refused: i, Bytes: int64(100 * (i + 1))})
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, w.ID)
	}
	// A wave is cut over only on its recorded identical cut-over comparison.
	for i, report := range map[int]string{1: strings.Repeat("c", 64), 2: strings.Repeat("d", 64)} {
		if _, _, err := service.DB.RecordMigrationComparison(ctx, scope, strings.Repeat(strconv.Itoa(i+1), 64), store.MigrationComparison{Wave: ids[i], Purpose: "cut_over",
			ReportSHA256: report, Identical: i + 2, CheckedAt: time.Now()}, nil); err != nil {
			t.Fatal(err)
		}
		if _, err := service.DB.CutOverMigrationWave(ctx, scope, ids[i], report); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := service.DB.RollBackMigrationWave(ctx, scope, ids[2], 1, strings.Repeat("e", 64)); err != nil {
		t.Fatal(err)
	}

	var page store.MigrationWavePage
	// Decode into a fresh page each time: an absent next must read as none.
	decode := func(raw []byte, into *store.MigrationWavePage) error {
		*into = store.MigrationWavePage{}
		return json.Unmarshal(raw, into)
	}
	_, raw := browserRequest(t, server, "GET", prefix+"/migration-waves", cookie, nil, "", 200)
	if decode(raw, &page) != nil || len(page.Waves) != 3 || page.Next != "" {
		t.Fatal("own waves", string(raw))
	}
	newest, middle, oldest := page.Waves[0], page.Waves[1], page.Waves[2]
	if got := []string{oldest.SourceAddress, middle.SourceAddress, newest.SourceAddress}; !slices.Equal(got, servers) {
		t.Fatal("the old servers are", got)
	}
	if newest.ID != ids[2] || newest.State != "rolled_back" || newest.Returned == nil || *newest.Returned != 1 || newest.RollbackSHA256 != strings.Repeat("e", 64) ||
		newest.RolledBackAt == nil || newest.CutOverAt == nil || newest.SourceUser != "initech" || newest.Target != "/migrated/initech" {
		t.Fatalf("newest wave %+v", newest)
	}
	if middle.ID != ids[1] || middle.State != "cut_over" || middle.ComparisonSHA256 != strings.Repeat("c", 64) || middle.CutOverAt == nil || middle.RolledBackAt != nil {
		t.Fatalf("middle wave %+v", middle)
	}
	if oldest.ID != ids[0] || oldest.State != "copied" || oldest.CutOverAt != nil || oldest.Copied != 2 || oldest.Refused != 0 || oldest.Bytes != 100 ||
		oldest.ManifestSHA256 != strings.Repeat("1", 64) || oldest.SourceHost != host {
		t.Fatalf("oldest wave %+v", oldest)
	}

	// Pages of two: the second picks up exactly where the first ended.
	_, raw = browserRequest(t, server, "GET", prefix+"/migration-waves?limit=2", cookie, nil, "", 200)
	if decode(raw, &page) != nil || len(page.Waves) != 2 || page.Waves[1].ID != ids[1] || page.Next != ids[1] {
		t.Fatal("first page", string(raw))
	}
	_, raw = browserRequest(t, server, "GET", prefix+"/migration-waves?limit=2&after="+page.Next, cookie, nil, "", 200)
	if decode(raw, &page) != nil || len(page.Waves) != 1 || page.Waves[0].ID != ids[0] || page.Next != "" {
		t.Fatal("second page", string(raw))
	}
	for _, query := range []string{"?limit=0", "?limit=101", "?limit=x", "?after=" + secure.NewID(), "?after=not-a-wave"} {
		if _, body := browserRequest(t, server, "GET", prefix+"/migration-waves"+query, cookie, nil, "", 400); !strings.Contains(string(body), "invalid_migration_wave") {
			t.Fatal(query, string(body))
		}
	}
	var one store.MigrationWave
	if _, raw = browserRequest(t, server, "GET", prefix+"/migration-waves/"+ids[1], cookie, nil, "", 200); json.Unmarshal(raw, &one) != nil || one.ID != ids[1] || one.State != "cut_over" {
		t.Fatal("one wave", string(raw))
	}
	browserRequest(t, server, "GET", prefix+"/migration-waves/"+secure.NewID(), cookie, nil, "", 404)

	// Another account of the same partner sees none of them.
	tokenPath := filepath.Join(t.TempDir(), "other")
	if err := secure.WriteToken(tokenPath); err != nil {
		t.Fatal(err)
	}
	token, err := secure.ReadSecret(tokenPath, 64)
	if err != nil {
		t.Fatal(err)
	}
	defer token.Close()
	if _, err = service.DB.ChangeAccount(ctx, scope, "wave-other", store.AccountCommand{Operation: "create", ID: secure.NewID(), CredentialHash: secure.Digest(token.Bytes),
		Policy: &store.AccountPolicy{Label: "Other", Root: "/", Permissions: []string{"read", "list", "write"}}}); err != nil {
		t.Fatal(err)
	}
	other := map[string]string{"Authorization": "Bearer " + string(token.Bytes)}
	if _, raw = browserRequest(t, server, "GET", prefix+"/migration-waves", nil, other, "", 200); decode(raw, &page) != nil || len(page.Waves) != 0 {
		t.Fatal("another account saw the waves", string(raw))
	}
	browserRequest(t, server, "GET", prefix+"/migration-waves/"+ids[0], nil, other, "", 404)
	browserRequest(t, server, "GET", prefix+"/migration-waves?after="+ids[0], nil, other, "", 400)
}

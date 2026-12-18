//go:build integration

package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/store"
)

// TestNamespaceSearchShowsOnlyWhatAListingWouldShow searches names over
// HTTPS on real PostgreSQL as an administrator, a reader shut out of one
// private folder by its mode, and an account rooted in one folder. Each sees
// exactly the names a listing of their folders would show; % and _ in a
// query are plain characters; pages continue from their cursor.
func TestNamespaceSearchShowsOnlyWhatAListingWouldShow(t *testing.T) {
	service, scope, admin, server := browserAPI(t, time.Minute)
	ctx := context.Background()
	base := "/v1/tenants/" + scope.Tenant + "/partners/" + scope.Partner
	private := uint32(0o700)
	open := uint32(0o755)
	for _, d := range []struct {
		path string
		mode *uint32
	}{{"/clients", &open}, {"/clients/acme", &open}, {"/clients/acme/private", &private}, {"/clients/beta", &open}} {
		if _, err := service.PathCommand(ctx, scope, "search-mkdir"+strings.ReplaceAll(d.path, "/", "-"), store.PathCommand{Operation: "mkdir", Path: d.path, Mode: d.mode}); err != nil {
			t.Fatal(err)
		}
	}
	for _, p := range []string{"/clients/acme/invoice-2026.csv", "/clients/acme/private/invoice-secret.csv", "/clients/beta/INVOICE-b.pdf", "/clients/beta/report.csv",
		"/clients/beta/50%_off.txt", "/clients/beta/a_b.txt", "/clients/beta/acb.txt", "/top-invoice.txt"} {
		content := []byte("content of " + p)
		key := "search-file-" + secure.Digest([]byte(p))[:16]
		file, _, err := service.Accept(ctx, scope, key, int64(len(content)), secure.Digest(content), bytes.NewReader(content))
		if err != nil {
			t.Fatal(err)
		}
		if _, err = service.PathCommand(ctx, scope, key+"-publish", store.PathCommand{Operation: "publish", Path: p, FileID: file.ID}); err != nil {
			t.Fatal(err)
		}
	}
	account := func(name, root string, permissions ...string) []byte {
		token := []byte(secure.Digest([]byte("search-token-" + name)))
		if _, err := service.DB.ChangeAccount(ctx, scope, "search-account-"+name, store.AccountCommand{Operation: "create", ID: secure.NewID(), CredentialHash: secure.Digest(token),
			Policy: &store.AccountPolicy{Label: name, Root: root, Permissions: permissions}}); err != nil {
			t.Fatal(err)
		}
		return token
	}
	reader := account("reader", "/", "list", "read")
	beta := account("beta", "/clients/beta", "list", "read")
	writer := account("writer", "/", "write")
	search := func(token []byte, path, q, after string, limit, want int) custody.PathPage {
		t.Helper()
		v := url.Values{"q": {q}, "path": {path}, "limit": {strconv.Itoa(limit)}}
		if after != "" {
			v.Set("after", after)
		}
		_, raw := exchangeAPIRequest(t, server, "GET", base+"/namespace/search?"+v.Encode(), nil, map[string]string{"Authorization": "Bearer " + string(token)}, nil, want)
		var page custody.PathPage
		if want == 200 && json.Unmarshal(raw, &page) != nil {
			t.Fatalf("search page: %s", raw)
		}
		return page
	}
	paths := func(p custody.PathPage) string {
		out := []string{}
		for _, e := range p.Entries {
			out = append(out, e.Path)
		}
		sort.Strings(out)
		return strings.Join(out, ",")
	}
	if got := paths(search(admin.Bytes, "/", "invoice", "", 50, 200)); got != "/clients/acme/invoice-2026.csv,/clients/acme/private/invoice-secret.csv,/clients/beta/INVOICE-b.pdf,/top-invoice.txt" {
		t.Fatalf("administrator: %s", got)
	}
	if got := paths(search(reader, "/", "INVOICE", "", 50, 200)); got != "/clients/acme/invoice-2026.csv,/clients/beta/INVOICE-b.pdf,/top-invoice.txt" {
		t.Fatalf("a reader saw into a private folder: %s", got)
	}
	if got := paths(search(beta, "/", "invoice", "", 50, 200)); got != "/INVOICE-b.pdf" {
		t.Fatalf("a folder-rooted account: %s", got)
	}
	if got := paths(search(reader, "/clients/acme", "invoice", "", 50, 200)); got != "/clients/acme/invoice-2026.csv" {
		t.Fatalf("searching below a folder: %s", got)
	}
	if got := paths(search(reader, "/", "50%", "", 50, 200)); got != "/clients/beta/50%_off.txt" {
		t.Fatalf("%% matched as a wildcard: %s", got)
	}
	if got := paths(search(reader, "/", "a_b", "", 50, 200)); got != "/clients/beta/a_b.txt" {
		t.Fatalf("_ matched as a wildcard: %s", got)
	}
	first := search(reader, "/", "invoice", "", 1, 200)
	second := search(reader, "/", "invoice", first.Next, 1, 200)
	third := search(reader, "/", "invoice", second.Next, 1, 200)
	if len(first.Entries) != 1 || first.Next == "" || len(second.Entries) != 1 || len(third.Entries) != 1 || third.Next != "" ||
		paths(first)+","+paths(second)+","+paths(third) != "/clients/acme/invoice-2026.csv,/clients/beta/INVOICE-b.pdf,/top-invoice.txt" {
		t.Fatalf("pages: %+v %+v %+v", first, second, third)
	}
	search(reader, "/clients/acme/private", "invoice", "", 50, 403)
	search(writer, "/", "invoice", "", 50, 403)
	for _, q := range []string{"a", strings.Repeat("x", 101), "tab\tq"} {
		if _, raw := exchangeAPIRequest(t, server, "GET", base+"/namespace/search?"+url.Values{"q": {q}}.Encode(), nil, map[string]string{"Authorization": "Bearer " + string(reader)}, nil, 400); !strings.Contains(string(raw), "invalid_search_query") {
			t.Fatalf("query %q: %s", q, raw)
		}
	}
	search(reader, "/", "invoice", "", 101, 400)
}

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

// Over HTTPS an account manager declares and cancels migration freeze
// windows, from a credential or a browser session; every account of the
// partner reads them, newest start first in pages; an ordinary account is
// refused changes, and malformed requests are refused by name.
func TestMigrationFreezeWindowsOverHTTPS(t *testing.T) {
	service, scope, credential, server := browserAPI(t, time.Minute)
	ctx := context.Background()
	cookie, csrf := loginBrowser(t, server, scope, credential)
	prefix := "/v1/tenants/" + scope.Tenant + "/partners/" + scope.Partner + "/migration-freeze-windows"
	manager := func(key string) map[string]string {
		return map[string]string{"Authorization": "Bearer " + string(credential.Bytes), "Idempotency-Key": key}
	}
	now := time.Now().UTC().Truncate(time.Second)
	body := func(start, end time.Time, reason string) string {
		raw, _ := json.Marshal(map[string]any{"starts_at": start.Format(time.RFC3339), "ends_at": end.Format(time.RFC3339), "reason": reason})
		return string(raw)
	}
	var window store.MigrationFreezeWindow
	_, raw := browserRequest(t, server, "POST", prefix, nil, manager("https-freeze-close"), body(now.Add(-time.Minute), now.Add(time.Hour), "month-end close"), 201)
	if json.Unmarshal(raw, &window) != nil || window.State != "in_force" || window.Reason != "month-end close" || !window.EndsAt.Equal(now.Add(time.Hour)) ||
		window.ID != store.MigrationFreezeID(scope.Tenant, scope.Partner, "https-freeze-close") {
		t.Fatal("declared", string(raw))
	}
	var replay store.MigrationFreezeWindow
	if _, raw = browserRequest(t, server, "POST", prefix, nil, manager("https-freeze-close"), body(now.Add(-time.Minute), now.Add(time.Hour), "month-end close"), 200); json.Unmarshal(raw, &replay) != nil ||
		!replay.Replayed || replay.ID != window.ID {
		t.Fatal("declared again", string(raw))
	}
	if _, raw = browserRequest(t, server, "POST", prefix, nil, manager("https-freeze-close"), body(now, now.Add(time.Hour), "another reason"), 409); !strings.Contains(string(raw), "idempotency_conflict") {
		t.Fatal("the same key for another window", string(raw))
	}
	_, raw = browserRequest(t, server, "POST", prefix, nil, manager("https-freeze-later"), body(now.Add(48*time.Hour), now.Add(72*time.Hour), "holiday"), 201)
	var later store.MigrationFreezeWindow
	if json.Unmarshal(raw, &later) != nil || later.State != "upcoming" {
		t.Fatal("upcoming", string(raw))
	}
	for name, request := range map[string]struct {
		key, body string
	}{
		"no key":             {"", body(now, now.Add(time.Hour), "close")},
		"fractional seconds": {"https-freeze-bad", `{"starts_at":"` + now.Format(time.RFC3339) + `","ends_at":"` + now.Add(time.Hour).Add(time.Millisecond).Format(time.RFC3339Nano) + `","reason":"close"}`},
		"end before start":   {"https-freeze-bad", body(now, now.Add(-time.Hour), "close")},
		"too long":           {"https-freeze-bad", body(now, now.Add(91*24*time.Hour), "close")},
		"a line break":       {"https-freeze-bad", body(now, now.Add(time.Hour), "close\nnow")},
		"an unknown field":   {"https-freeze-bad", `{"starts_at":"` + now.Format(time.RFC3339) + `","ends_at":"` + now.Add(time.Hour).Format(time.RFC3339) + `","reason":"close","scope":"all"}`},
	} {
		headers := manager(request.key)
		if request.key == "" {
			delete(headers, "Idempotency-Key")
		}
		if _, raw = browserRequest(t, server, "POST", prefix, nil, headers, request.body, 400); !strings.Contains(string(raw), "invalid_migration_freeze") {
			t.Fatal(name, string(raw))
		}
	}

	// An ordinary account of the partner reads the windows but changes none.
	tokenPath := filepath.Join(t.TempDir(), "operator")
	if err := secure.WriteToken(tokenPath); err != nil {
		t.Fatal(err)
	}
	token, err := secure.ReadSecret(tokenPath, 64)
	if err != nil {
		t.Fatal(err)
	}
	defer token.Close()
	if _, err = service.DB.ChangeAccount(ctx, scope, "freeze-operator", store.AccountCommand{Operation: "create", ID: secure.NewID(), CredentialHash: secure.Digest(token.Bytes),
		Policy: &store.AccountPolicy{Label: "Operator", Root: "/", Permissions: []string{"read", "list", "write"}}}); err != nil {
		t.Fatal(err)
	}
	operator := func(key string) map[string]string {
		headers := map[string]string{"Authorization": "Bearer " + string(token.Bytes)}
		if key != "" {
			headers["Idempotency-Key"] = key
		}
		return headers
	}
	var page store.MigrationFreezePage
	decode := func(raw []byte) error {
		page = store.MigrationFreezePage{}
		return json.Unmarshal(raw, &page)
	}
	if _, raw = browserRequest(t, server, "GET", prefix+"?limit=1", nil, operator(""), "", 200); decode(raw) != nil || len(page.Windows) != 1 || page.Windows[0].ID != later.ID ||
		page.Next != later.ID {
		t.Fatal("first page", string(raw))
	}
	if _, raw = browserRequest(t, server, "GET", prefix+"?limit=1&after="+page.Next, nil, operator(""), "", 200); decode(raw) != nil || len(page.Windows) != 1 ||
		page.Windows[0].ID != window.ID || page.Next != "" {
		t.Fatal("second page", string(raw))
	}
	for _, query := range []string{"?limit=0", "?limit=101", "?limit=x", "?after=" + secure.NewID()} {
		if _, raw = browserRequest(t, server, "GET", prefix+query, nil, operator(""), "", 400); !strings.Contains(string(raw), "invalid_migration_freeze") {
			t.Fatal(query, string(raw))
		}
	}
	browserRequest(t, server, "POST", prefix, nil, operator("operator-freeze"), body(now, now.Add(time.Hour), "close"), 403)
	browserRequest(t, server, "POST", prefix+"/"+window.ID+"/cancel", nil, operator("operator-cancel"), "", 403)

	// The manager cancels from the browser; again answers the same window.
	browserHeaders := map[string]string{"Origin": server.URL, "X-CSRF-Token": csrf, "Idempotency-Key": "browser-cancel"}
	var cancelled store.MigrationFreezeWindow
	if _, raw = browserRequest(t, server, "POST", prefix+"/"+window.ID+"/cancel", cookie, browserHeaders, "", 200); json.Unmarshal(raw, &cancelled) != nil ||
		cancelled.State != "cancelled" || cancelled.CancelledAt == nil {
		t.Fatal("cancelled", string(raw))
	}
	browserRequest(t, server, "POST", prefix+"/"+secure.NewID()+"/cancel", cookie, browserHeaders, "", 404)
}

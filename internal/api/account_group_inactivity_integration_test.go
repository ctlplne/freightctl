//go:build integration

package api

import (
	"context"
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/jackc/pgx/v5"
)

// TestAccountGroupInactivityOverHTTPS drives a group's own inactivity rule
// through the real HTTPS API on real PostgreSQL. With the partner's rule
// off, a browser manager gives the contractors group 30 days under CSRF; a
// repeat is a replay; malformed, stale and unknown-group requests are
// refused by name. Forty days on, the member is refused by bearer token and
// shown inactive with the group's date, the group's rule counts it and the
// preview agrees; retiring the group lets it sign in again, and a retired
// group cannot be given a rule.
func TestAccountGroupInactivityOverHTTPS(t *testing.T) {
	service, scope, credential, server := browserAPI(t, time.Minute)
	ctx := context.Background()
	cookie, csrf := loginBrowser(t, server, scope, credential)
	prefix := "/v1/tenants/" + scope.Tenant + "/partners/" + scope.Partner
	write := map[string]string{"Origin": server.URL, "X-CSRF-Token": csrf, "Content-Type": "application/json"}

	// The fixture's own database, as its owner, stands in for time passing.
	ref, err := secure.ReadSecret(os.Getenv("FREIGHTCTL_TEST_ADMIN_FILE"), 4096)
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(string(ref.Bytes))
	ref.Close()
	if err != nil {
		t.Fatal("admin reference unreadable")
	}
	u.Path = "/" + service.DB.Pool.Config().ConnConfig.Database
	admin, err := pgx.Connect(ctx, u.String())
	if err != nil {
		t.Fatal("fixture admin connection failed")
	}
	defer admin.Close(ctx)
	age := func(sql string, args ...any) {
		t.Helper()
		tx, err := admin.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(ctx)
		if _, err = tx.Exec(ctx, `SET LOCAL session_replication_role=replica`); err != nil {
			t.Fatal(err)
		}
		if _, err = tx.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
		if err = tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}

	// A contractor that signs in with its own token, in the contractors group.
	tokenPath := filepath.Join(t.TempDir(), "contractor")
	if err = secure.WriteToken(tokenPath); err != nil {
		t.Fatal(err)
	}
	token, err := secure.ReadSecret(tokenPath, 64)
	if err != nil {
		t.Fatal(err)
	}
	defer token.Close()
	contractor := secure.NewID()
	if _, err = service.DB.ChangeAccount(ctx, scope, "group-inactivity-contractor", store.AccountCommand{Operation: "create", ID: contractor, CredentialHash: secure.Digest(token.Bytes),
		Policy: &store.AccountPolicy{Label: "Contractor", Root: "/", Permissions: []string{"read", "list"}}}); err != nil {
		t.Fatal(err)
	}
	group := secure.NewID()
	if _, err = service.DB.ChangeAccountGroup(ctx, scope, store.AccountGroupCommand{Operation: "create", ID: group,
		Group: &store.AccountGroupInput{Label: "Contractors", Members: []string{contractor}}}); err != nil {
		t.Fatal(err)
	}
	bearer := map[string]string{"Authorization": "Bearer " + string(token.Bytes)}
	rulePath := prefix + "/account-groups/" + group + "/inactivity"

	_, raw := browserRequest(t, server, "GET", rulePath, cookie, nil, "", 200)
	var view accountGroupInactivityView
	if json.Unmarshal(raw, &view) != nil || view.Rule == nil || view.Rule.GroupID != group || view.Rule.Revision != 0 || view.Rule.InactiveDays != nil {
		t.Fatal("initial group rule", string(raw))
	}
	for _, bad := range []string{`{"inactive_days":30}`, `{"expected_revision":0}`, `{"inactive_days":6,"expected_revision":0}`, `{"inactive_days":30,"expected_revision":0,"x":1}`} {
		_, body := browserRequest(t, server, "PUT", rulePath, cookie, write, bad, 400)
		if !json.Valid(body) {
			t.Fatal("refusal body", string(body))
		}
	}
	browserRequest(t, server, "PUT", prefix+"/account-groups/"+secure.NewID()+"/inactivity", cookie, write, `{"inactive_days":30,"expected_revision":0}`, 404)
	browserRequest(t, server, "PUT", rulePath, cookie, write, `{"inactive_days":30,"expected_revision":3}`, 409)
	browserRequest(t, server, "PUT", rulePath, cookie, map[string]string{"Origin": server.URL, "Content-Type": "application/json"}, `{"inactive_days":30,"expected_revision":0}`, 403)
	_, raw = browserRequest(t, server, "PUT", rulePath, cookie, write, `{"inactive_days":30,"expected_revision":0}`, 200)
	var set store.AccountGroupInactivityResult
	if json.Unmarshal(raw, &set) != nil || set.Rule.Revision != 1 || set.Replayed || set.Rule.EnabledAt == nil || *set.Rule.InactiveDays != 30 {
		t.Fatal("set group rule", string(raw))
	}
	browserRequest(t, server, "GET", prefix+"/identity", nil, bearer, "", 200)

	// Forty days pass: the contractor is refused and shown inactive, by the
	// group's rule alone (the partner's is off).
	age(`UPDATE account_activity SET last_used_at=last_used_at-interval '40 days' WHERE actor_id=$1`, contractor)
	age(`UPDATE account_group_inactivity_policies SET enabled_at=enabled_at-interval '40 days'`)
	browserRequest(t, server, "GET", prefix+"/identity", nil, bearer, "", 401)
	_, raw = browserRequest(t, server, "GET", prefix+"/accounts/"+contractor, cookie, nil, "", 200)
	var shown store.Account
	// The group's 30 days count from the later of the last use and the
	// rule's start, which came moments after the account was stamped.
	if json.Unmarshal(raw, &shown) != nil || shown.State != "inactive" || shown.StopsAt == nil || shown.LastUsedAt == nil ||
		shown.StopsAt.Before(shown.LastUsedAt.Add(30*24*time.Hour)) || shown.StopsAt.After(shown.LastUsedAt.Add(30*24*time.Hour+time.Minute)) {
		t.Fatal("stopped member", string(raw))
	}
	browserRequest(t, server, "GET", rulePath+"?preview_days=6", cookie, nil, "", 400)
	_, raw = browserRequest(t, server, "GET", rulePath+"?preview_days=35", cookie, nil, "", 200)
	if json.Unmarshal(raw, &view) != nil || view.Rule.Stopped != 1 || view.Preview == nil || view.Preview.WouldStop != 1 {
		t.Fatal("group counts and preview", string(raw))
	}

	// Retiring the group lifts its rule; a retired group gets no rule, but
	// its rule can still be turned off.
	if _, err = service.DB.ChangeAccountGroup(ctx, scope, store.AccountGroupCommand{Operation: "retire", ID: group, ExpectedRevision: 1}); err != nil {
		t.Fatal(err)
	}
	browserRequest(t, server, "GET", prefix+"/identity", nil, bearer, "", 200)
	browserRequest(t, server, "PUT", rulePath, cookie, write, `{"inactive_days":60,"expected_revision":1}`, 409)
	_, raw = browserRequest(t, server, "PUT", rulePath, cookie, write, `{"inactive_days":null,"expected_revision":1}`, 200)
	if json.Unmarshal(raw, &set) != nil || set.Rule.Revision != 2 || set.Rule.InactiveDays != nil {
		t.Fatal("turn a retired group's rule off", string(raw))
	}
}

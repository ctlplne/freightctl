//go:build integration

package api

import (
	"context"
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/jackc/pgx/v5"
)

// TestAccountInactivityOverHTTPS drives the inactivity rule through the
// real HTTPS API on real PostgreSQL: a browser manager sets the rule under
// CSRF, an account unused past the rule is refused by bearer token and
// listed as inactive with its stamp, a preview counts it, malformed input
// is refused by name, and reactivation lets it sign in again while a
// repeat changes nothing.
func TestAccountInactivityOverHTTPS(t *testing.T) {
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

	// A worker account that signs in with its own token.
	tokenPath := filepath.Join(t.TempDir(), "worker")
	if err = secure.WriteToken(tokenPath); err != nil {
		t.Fatal(err)
	}
	token, err := secure.ReadSecret(tokenPath, 64)
	if err != nil {
		t.Fatal(err)
	}
	defer token.Close()
	workerID := secure.NewID()
	if _, err = service.DB.ChangeAccount(ctx, scope, "inactivity-worker", store.AccountCommand{Operation: "create", ID: workerID, CredentialHash: secure.Digest(token.Bytes),
		Policy: &store.AccountPolicy{Label: "Worker", Root: "/", Permissions: []string{"read", "list"}}}); err != nil {
		t.Fatal(err)
	}
	bearer := map[string]string{"Authorization": "Bearer " + string(token.Bytes)}
	browserRequest(t, server, "GET", prefix+"/identity", nil, bearer, "", 200)

	// The rule starts unset; setting it needs CSRF, valid days and the
	// current revision.
	_, raw := browserRequest(t, server, "GET", prefix+"/account-inactivity", cookie, nil, "", 200)
	var view struct {
		Rule    store.AccountInactivity         `json:"rule"`
		Preview *store.AccountInactivityPreview `json:"preview"`
	}
	if json.Unmarshal(raw, &view) != nil || view.Rule.Revision != 0 || view.Rule.InactiveDays != nil {
		t.Fatal("initial rule", string(raw))
	}
	browserRequest(t, server, "PUT", prefix+"/account-inactivity", cookie, map[string]string{"Origin": server.URL, "Content-Type": "application/json"}, `{"inactive_days":30,"expected_revision":0}`, 403)
	for _, bad := range []string{`{"inactive_days":6,"expected_revision":0}`, `{"inactive_days":30}`, `{"expected_revision":0}`, `{"inactive_days":30,"expected_revision":0,"extra":1}`} {
		_, body := browserRequest(t, server, "PUT", prefix+"/account-inactivity", cookie, write, bad, 400)
		if !strings.Contains(string(body), "invalid_account_inactivity") {
			t.Fatal("malformed rule", bad, string(body))
		}
	}
	browserRequest(t, server, "PUT", prefix+"/account-inactivity", cookie, write, `{"inactive_days":30,"expected_revision":4}`, 409)
	_, raw = browserRequest(t, server, "PUT", prefix+"/account-inactivity", cookie, write, `{"inactive_days":30,"expected_revision":0}`, 200)
	var set store.AccountInactivityResult
	if json.Unmarshal(raw, &set) != nil || set.Rule.Revision != 1 || set.Replayed || set.Rule.EnabledAt == nil {
		t.Fatal("set rule", string(raw))
	}
	browserRequest(t, server, "GET", prefix+"/identity", nil, bearer, "", 200)

	// Forty days pass: the worker is refused and listed as inactive.
	age(`UPDATE account_activity SET last_used_at=last_used_at-interval '40 days' WHERE actor_id=$1`, workerID)
	age(`UPDATE account_inactivity_policies SET enabled_at=enabled_at-interval '40 days'`)
	browserRequest(t, server, "GET", prefix+"/identity", nil, bearer, "", 401)
	_, raw = browserRequest(t, server, "GET", prefix+"/accounts/"+workerID, cookie, nil, "", 200)
	var worker store.Account
	if json.Unmarshal(raw, &worker) != nil || worker.State != "inactive" || worker.LastUsedAt == nil || worker.StopsAt == nil || !worker.StopsAt.Before(time.Now()) {
		t.Fatal("stopped account", string(raw))
	}
	browserRequest(t, server, "GET", prefix+"/account-inactivity?preview_days=6", cookie, nil, "", 400)
	_, raw = browserRequest(t, server, "GET", prefix+"/account-inactivity?preview_days=7", cookie, nil, "", 200)
	if json.Unmarshal(raw, &view) != nil || view.Rule.Stopped != 1 || view.Preview == nil || view.Preview.WouldStop != 1 {
		t.Fatal("stopped count and preview", string(raw))
	}

	// Reactivation takes an empty object, names an existing account, and
	// lets the worker sign in again; a repeat changes nothing.
	browserRequest(t, server, "POST", prefix+"/accounts/"+workerID+"/reactivate", cookie, map[string]string{"Origin": server.URL, "Content-Type": "application/json"}, `{}`, 403)
	browserRequest(t, server, "POST", prefix+"/accounts/"+workerID+"/reactivate", cookie, write, `{"account_id":"x"}`, 400)
	browserRequest(t, server, "POST", prefix+"/accounts/"+secure.NewID()+"/reactivate", cookie, write, `{}`, 404)
	browserRequest(t, server, "POST", prefix+"/accounts/"+workerID+"/reactivate", nil, bearer, `{}`, 401)
	_, raw = browserRequest(t, server, "POST", prefix+"/accounts/"+workerID+"/reactivate", cookie, write, `{}`, 200)
	var back store.AccountReactivation
	if json.Unmarshal(raw, &back) != nil || !back.Reactivated || back.Account.State != "active" || back.Account.Revision != worker.Revision {
		t.Fatal("reactivation", string(raw))
	}
	browserRequest(t, server, "GET", prefix+"/identity", nil, bearer, "", 200)
	_, raw = browserRequest(t, server, "POST", prefix+"/accounts/"+workerID+"/reactivate", cookie, write, `{}`, 200)
	if json.Unmarshal(raw, &back) != nil || back.Reactivated {
		t.Fatal("repeated reactivation", string(raw))
	}

	// Turning the rule off is the next revision; the stale revision is refused.
	browserRequest(t, server, "PUT", prefix+"/account-inactivity", cookie, write, `{"inactive_days":null,"expected_revision":0}`, 409)
	_, raw = browserRequest(t, server, "PUT", prefix+"/account-inactivity", cookie, write, `{"inactive_days":null,"expected_revision":1}`, 200)
	if json.Unmarshal(raw, &set) != nil || set.Rule.Revision != 2 || set.Rule.InactiveDays != nil || set.Rule.EnabledAt != nil {
		t.Fatal("turn off", string(raw))
	}
}

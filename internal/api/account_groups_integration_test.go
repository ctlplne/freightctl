//go:build integration

package api

import (
	"encoding/json"
	"strconv"
	"strings"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
)

// TestAccountGroupsOverHTTPSLimitAGroupFolderToItsMembers drives account
// groups over real HTTPS on real PostgreSQL: only an account manager keeps
// groups and refusals are named; the administrator names a group on a
// folder; a member uploads into it and the file takes the folder's group; a
// non-member cannot list the folder or download the file; the independent
// SQL source check agrees for both; and clearing the group opens the
// folder to every account again.
func TestAccountGroupsOverHTTPSLimitAGroupFolderToItsMembers(t *testing.T) {
	service, scope, admin, server := browserAPI(t, time.Minute)
	ctx := t.Context()
	base := "/v1/tenants/" + scope.Tenant + "/partners/" + scope.Partner
	account := func(label string) (string, []byte) {
		t.Helper()
		token := []byte(secure.Digest([]byte("group https " + label + secure.NewID())))
		id := secure.NewID()
		if _, err := service.DB.ChangeAccount(ctx, scope, "group-https-"+label, store.AccountCommand{Operation: "create", ID: id, CredentialHash: secure.Digest(token),
			Policy: &store.AccountPolicy{Label: label, Root: "/", Permissions: []string{"read", "write", "list", "manage_paths", "deliver"}}}); err != nil {
			t.Fatal(err)
		}
		return id, token
	}
	aliceID, alice := account("alice")
	bobID, bob := account("bob")
	call := func(token []byte, method, path string, headers map[string]string, body string, want int) []byte {
		t.Helper()
		h := map[string]string{"Authorization": "Bearer " + string(token), "Content-Type": "application/json"}
		for k, v := range headers {
			h[k] = v
		}
		var raw []byte
		if body != "" {
			raw = []byte(body)
		}
		_, out := exchangeAPIRequest(t, server, method, base+path, nil, h, raw, want)
		return out
	}
	refused := func(out []byte, code string) {
		t.Helper()
		var e map[string]string
		if json.Unmarshal(out, &e) != nil || e["error"] != code {
			t.Fatalf("refusal %s, want %s", out, code)
		}
	}
	groupID := secure.NewID()
	create := `{"operation":"create","id":"` + groupID + `","expected_revision":0,"group":{"label":"Finance","members":["` + aliceID + `"]}}`
	refused(call(alice, "POST", "/account-groups", nil, create, 403), "permission_denied")
	refused(call(admin.Bytes, "POST", "/account-groups", nil, `{"operation":"create","id":"`+secure.NewID()+`","expected_revision":0,"group":{"label":"X","members":["`+secure.NewID()+`"]}}`, 400), "invalid_account_group")
	refused(call(admin.Bytes, "POST", "/account-groups", nil, `{"operation":"create","id":"`+groupID+`","expected_revision":0,"group":{"label":"Finance","members":[]},"extra":1}`, 400), "invalid_account_group")
	var made store.AccountGroupResult
	if json.Unmarshal(call(admin.Bytes, "POST", "/account-groups", nil, create, 200), &made) != nil || made.Group.Revision != 1 || made.Group.Members[0] != aliceID {
		t.Fatal("create", made)
	}
	refused(call(admin.Bytes, "POST", "/account-groups", nil, `{"operation":"update","id":"`+secure.NewID()+`","expected_revision":1,"group":{"label":"Y","members":[]}}`, 404), "account_group_not_found")
	refused(call(admin.Bytes, "POST", "/account-groups", nil, `{"operation":"update","id":"`+groupID+`","expected_revision":7,"group":{"label":"Finance","members":[]}}`, 409), "revision_conflict")
	refused(call(alice, "GET", "/account-groups", nil, "", 403), "permission_denied")

	command := func(token []byte, key, body string, want int) store.PathResult {
		t.Helper()
		var r store.PathResult
		out := call(token, "POST", "/namespace/commands", map[string]string{"Idempotency-Key": key}, body, want)
		json.Unmarshal(out, &r)
		return r
	}
	folder := command(admin.Bytes, "group-https-mkdir", `{"operation":"mkdir","path":"/finance","mode":504}`, 200)
	named := command(admin.Bytes, "group-https-name", `{"operation":"setstat","path":"/finance","group_id":"`+groupID+`","expected_revision":`+strconv.FormatInt(folder.Entry.Revision, 10)+`}`, 200)
	if named.Entry.Group != groupID || named.Entry.Mode != 0o770 {
		t.Fatal("the folder did not name the group", named)
	}
	refused(call(admin.Bytes, "POST", "/namespace/commands", map[string]string{"Idempotency-Key": "group-https-bad"}, `{"operation":"mkdir","path":"/x","group_id":"`+groupID+`"}`, 409), "operation_state_conflict")

	data := []byte("invoice,amount\nF-1,10.00\n")
	upload := map[string]string{"Idempotency-Key": "group-https-upload", "X-File-Size": strconv.Itoa(len(data)), "X-Content-SHA256": secure.Digest(data), "Content-Type": "application/octet-stream"}
	var accepted struct {
		File store.File `json:"file"`
	}
	if json.Unmarshal(call(alice, "PUT", "/namespace/file?path=/finance/invoices.csv", upload, string(data), 201), &accepted) != nil {
		t.Fatal("a member could not upload into the group's folder")
	}
	var stat store.PathEntry
	if json.Unmarshal(call(alice, "GET", "/namespace/stat?path=/finance/invoices.csv", nil, "", 200), &stat) != nil || stat.Group != groupID {
		t.Fatal("the uploaded file did not take its folder's group", stat)
	}
	call(alice, "GET", "/namespace/entries?path=/finance", nil, "", 200)
	refused(call(bob, "GET", "/namespace/entries?path=/finance", nil, "", 403), "permission_denied")
	if out := call(bob, "GET", "/namespace/file?path=/finance/invoices.csv", nil, "", 403); !strings.Contains(string(out), "permission_denied") {
		t.Fatal("a non-member downloaded a group file", string(out))
	}

	// The database's own source check (used by artifact exchanges) agrees.
	readable := func(as []byte, actor string) bool {
		t.Helper()
		tx, err := service.DB.Begin(ctx, store.Scope{Tenant: scope.Tenant, Partner: scope.Partner, TokenHash: secure.Digest(as)})
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Tx.Rollback(ctx)
		var ok bool
		if err = tx.Tx.QueryRow(ctx, `SELECT freightctl_exchange_actor_source_readable($1,$2,$3,$4)`, scope.Tenant, scope.Partner, accepted.File.ID, actor).Scan(&ok); err != nil {
			t.Fatal(err)
		}
		return ok
	}
	if !readable(alice, aliceID) || readable(bob, bobID) || !readable(bob, aliceID) {
		t.Fatal("the SQL source check disagrees with group membership")
	}

	// Clearing the group gives the group bits to every account again.
	current := command(admin.Bytes, "group-https-stat", `{"operation":"setstat","path":"/finance","group_id":"","expected_revision":`+strconv.FormatInt(named.Entry.Revision, 10)+`}`, 200)
	if current.Entry.Group != "" {
		t.Fatal("the group was not cleared", current)
	}
	call(bob, "GET", "/namespace/entries?path=/finance", nil, "", 200)
	var list struct {
		Groups []store.AccountGroup `json:"groups"`
	}
	if json.Unmarshal(call(admin.Bytes, "GET", "/account-groups", nil, "", 200), &list) != nil || len(list.Groups) != 1 || list.Groups[0].ID != groupID {
		t.Fatal("list", list)
	}
}

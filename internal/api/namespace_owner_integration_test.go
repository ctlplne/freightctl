//go:build integration

package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/audit"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/store"
)

// TestAdministratorGivesAFileToAnotherAccountOverHTTPS gives alice's
// owner-only file to bob through POST namespace/commands (setstat with
// owner_id), like chown. alice, its owner but not an administrator, is
// refused (permission_denied); an account that does not exist is not_found;
// owner_id on a rename is an operation_state_conflict. The administrator's
// change answers with bob as the owner and a retry with the same key
// replays it. Afterwards bob reads the file and alice, now just another
// account, cannot.
func TestAdministratorGivesAFileToAnotherAccountOverHTTPS(t *testing.T) {
	service, scope, admin, _ := browserAPI(t, time.Minute)
	ctx := t.Context()
	server := httptest.NewTLSServer(New(service, &audit.Service{DB: service.DB}))
	t.Cleanup(server.Close)
	server.Client().Timeout = 10 * time.Second
	base := "/v1/tenants/" + scope.Tenant + "/partners/" + scope.Partner
	bearer := func(token []byte, key string) map[string]string {
		return map[string]string{"Authorization": "Bearer " + string(token), "Idempotency-Key": key}
	}
	refused := func(raw []byte, code string) {
		t.Helper()
		var e map[string]string
		if json.Unmarshal(raw, &e) != nil || e["error"] != code {
			t.Fatalf("refusal %s, want %s", raw, code)
		}
	}
	account := func(label string, permissions ...string) (string, []byte, store.Scope) {
		t.Helper()
		token := []byte(secure.Digest([]byte("owner over https " + label + secure.NewID())))
		id := secure.NewID()
		if _, err := service.DB.ChangeAccount(ctx, scope, "owner-https-"+label, store.AccountCommand{Operation: "create", ID: id, CredentialHash: secure.Digest(token),
			Policy: &store.AccountPolicy{Label: label, Root: "/", Permissions: permissions}}); err != nil {
			t.Fatal(err)
		}
		return id, token, store.Scope{Tenant: scope.Tenant, Partner: scope.Partner, TokenHash: secure.Digest(token)}
	}
	_, aliceToken, alice := account("alice", "read", "write", "list", "manage_paths")
	bobID, _, bob := account("bob", "read", "list")
	open, ownerOnly := uint32(0o777), uint32(0o600)
	if _, err := service.PathCommand(ctx, scope, "owner-https-team", store.PathCommand{Operation: "mkdir", Path: "/team", Mode: &open}); err != nil {
		t.Fatal(err)
	}
	data := []byte("account;balance\nalice;10\n")
	if _, _, err := service.AcceptAt(ctx, alice, "owner-https-upload", int64(len(data)), secure.Digest(data), bytes.NewReader(data),
		custody.UploadTarget{Path: "/team/a.csv", RequireAbsent: true, Mode: &ownerOnly}); err != nil {
		t.Fatal(err)
	}
	current, err := service.StatPath(ctx, scope, "/team/a.csv")
	if err != nil {
		t.Fatal(err)
	}
	revision := strconv.FormatInt(current.Revision, 10)
	command := func(token []byte, key, body string, want int) []byte {
		t.Helper()
		_, raw := exchangeAPIRequest(t, server, "POST", base+"/namespace/commands", nil, bearer(token, key), []byte(body), want)
		return raw
	}
	give := `{"operation":"setstat","path":"/team/a.csv","owner_id":"` + bobID + `","expected_revision":` + revision + `}`
	refused(command(aliceToken, "owner-https-alice", give, 403), "permission_denied")
	refused(command(admin.Bytes, "owner-https-unknown", `{"operation":"setstat","path":"/team/a.csv","owner_id":"`+secure.NewID()+`","expected_revision":`+revision+`}`, 404), "not_found")
	refused(command(admin.Bytes, "owner-https-rename", `{"operation":"rename","path":"/team/a.csv","target":"/team/b.csv","owner_id":"`+bobID+`","expected_revision":`+revision+`}`, 409), "operation_state_conflict")

	var given store.PathResult
	if err = json.Unmarshal(command(admin.Bytes, "owner-https-admin", give, 200), &given); err != nil || given.Replayed || given.Entry.Owner != bobID || given.Entry.Mode != ownerOnly {
		t.Fatalf("the administrator's change: %+v %v", given, err)
	}
	var again store.PathResult
	if err = json.Unmarshal(command(admin.Bytes, "owner-https-admin", give, 200), &again); err != nil || !again.Replayed || again.Entry.EventID != given.Entry.EventID {
		t.Fatalf("a retried change: %+v %v", again, err)
	}
	read := func(s store.Scope) error {
		t.Helper()
		_, file, err := service.DownloadPath(ctx, s, "/team/a.csv")
		if err == nil {
			file.Close()
		}
		return err
	}
	if err = read(bob); err != nil {
		t.Fatal("the new owner cannot read the file", err)
	}
	if err = read(alice); !errors.Is(err, store.ErrForbidden) {
		t.Fatal("the old owner still reads an owner-only file", err)
	}
	t.Logf("an owner-only file given from alice to bob over HTTPS by the administrator; alice refused, unknown account and owner_id on rename refused, the retry replayed")
}

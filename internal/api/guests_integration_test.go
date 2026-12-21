//go:build integration

package api

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
)

// TestGuestAccountsOverHTTPSWithStockCurl has an administrator delegate
// folders to a regular inviter, the inviter invite a guest, and the guest
// redeem its invitation, download, upload and get confined to its folder with
// the system's stock curl. Recovery replaces the credential and revocation
// ends it.
func TestGuestAccountsOverHTTPSWithStockCurl(t *testing.T) {
	service, scope, admin, server := browserAPI(t, time.Minute)
	ctx := context.Background()
	base := "/v1/tenants/" + scope.Tenant + "/partners/" + scope.Partner
	// Directory modes still apply to guests like any account: the shared
	// folder is group-writable so the guest may add a file to it.
	shared := uint32(0o770)
	for _, dir := range []string{"/clients", "/clients/acme", "/internal"} {
		command := store.PathCommand{Operation: "mkdir", Path: dir}
		if dir == "/clients/acme" {
			command.Mode = &shared
		}
		if _, err := service.PathCommand(ctx, scope, "guest-mkdir"+strings.ReplaceAll(dir, "/", "-"), command); err != nil {
			t.Fatal(err)
		}
	}
	put := func(path string, content []byte) {
		t.Helper()
		key := "guest-source" + strings.ReplaceAll(path, "/", "-")
		file, _, err := service.Accept(ctx, scope, key, int64(len(content)), secure.Digest(content), bytes.NewReader(content))
		if err != nil {
			t.Fatal(err)
		}
		if _, err = service.PathCommand(ctx, scope, key+"-publish", store.PathCommand{Operation: "publish", Path: path, FileID: file.ID}); err != nil {
			t.Fatal(err)
		}
	}
	statement := []byte("invoice,amount\nA-17,1200.00\n")
	put("/clients/acme/statement.csv", statement)
	put("/internal/payroll.csv", []byte("not for guests\n"))

	// A regular inviter: no admin, no accounts_manage.
	tokenPath := filepath.Join(t.TempDir(), "inviter")
	if err := secure.WriteToken(tokenPath); err != nil {
		t.Fatal(err)
	}
	inviterToken, err := secure.ReadSecret(tokenPath, 64)
	if err != nil {
		t.Fatal(err)
	}
	defer inviterToken.Close()
	inviterID := secure.NewID()
	if _, err = service.DB.ChangeAccount(ctx, scope, "create-guest-inviter", store.AccountCommand{Operation: "create", ID: inviterID, CredentialHash: secure.Digest(inviterToken.Bytes),
		Policy: &store.AccountPolicy{Label: "account manager for Acme", Root: "/", Permissions: []string{"read", "write", "list", "deliver"}}}); err != nil {
		t.Fatal(err)
	}
	as := func(token []byte, key string) map[string]string {
		h := map[string]string{"Authorization": "Bearer " + string(token), "Content-Type": "application/json"}
		if key != "" {
			h["Idempotency-Key"] = key
		}
		return h
	}
	invite := store.GuestInput{Label: "Acme auditor", Root: "/clients/acme", Permissions: []string{"list", "read", "write"}, ExpiresInSeconds: 86400, InvitationSeconds: 3600}
	inviteBody, _ := json.Marshal(invite)
	if _, raw := exchangeAPIRequest(t, server, "POST", base+"/guests", nil, as(inviterToken.Bytes, "invite-early"), inviteBody, 403); !strings.Contains(string(raw), "guest_not_delegated") {
		t.Fatalf("invited without a delegation: %s", raw)
	}
	delegation, _ := json.Marshal(store.GuestDelegationInput{InviterID: inviterID, Folders: []string{"/clients/acme"}, Permissions: []string{"list", "read", "write"}, MaxDays: 7, MaxGuests: 5})
	exchangeAPIRequest(t, server, "POST", base+"/guest-delegations", nil, as(inviterToken.Bytes, "self-delegate"), delegation, 403)
	exchangeAPIRequest(t, server, "POST", base+"/guest-delegations", nil, as(admin.Bytes, "delegate-1"), delegation, 200)
	_, raw := exchangeAPIRequest(t, server, "GET", base+"/guest-delegations", nil, as(admin.Bytes, ""), nil, 200)
	var delegations guestDelegationList
	if json.Unmarshal(raw, &delegations) != nil || len(delegations.Delegations) != 1 || delegations.Delegations[0].InviterID != inviterID {
		t.Fatalf("delegations: %s", raw)
	}
	exchangeAPIRequest(t, server, "POST", base+"/guests", nil, as(inviterToken.Bytes, "invite-extra"), append(inviteBody[:len(inviteBody)-1:len(inviteBody)-1], []byte(`,"extra":1}`)...), 400)
	outside := invite
	outside.Root = "/internal"
	outsideBody, _ := json.Marshal(outside)
	exchangeAPIRequest(t, server, "POST", base+"/guests", nil, as(inviterToken.Bytes, "invite-outside"), outsideBody, 403)
	_, raw = exchangeAPIRequest(t, server, "POST", base+"/guests", nil, as(inviterToken.Bytes, "invite-1"), inviteBody, 201)
	var issue store.GuestIssue
	if json.Unmarshal(raw, &issue) != nil || len(issue.Secret) != 64 || len(issue.Passcode) != 11 || issue.Guest.Status != "invited" {
		t.Fatalf("invite: %s", raw)
	}
	if _, raw = exchangeAPIRequest(t, server, "POST", base+"/guests", nil, as(inviterToken.Bytes, "invite-1"), inviteBody, 200); strings.Contains(string(raw), issue.Secret) || strings.Contains(string(raw), issue.Passcode) {
		t.Fatal("a replay showed the invitation secrets again")
	}

	// The guest's side, with stock curl. Secrets travel through files.
	dir := t.TempDir()
	ca := filepath.Join(dir, "ca.pem")
	if err = os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	write := func(name string, content []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, content, 0600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	curl := func(args ...string) (string, string) {
		t.Helper()
		cmd := exec.Command("curl", append([]string{"--silent", "--show-error", "--cacert", ca, "--max-time", "20", "--write-out", "\n%{http_code}"}, args...)...)
		cmd.Dir = dir
		var out, errOut bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &errOut
		if err := cmd.Run(); err != nil {
			t.Fatalf("curl: %v %s", err, errOut.String())
		}
		i := strings.LastIndex(out.String(), "\n")
		return out.String()[:i], out.String()[i+1:]
	}
	redeem := func(name string, i *store.GuestIssue, passcode string) (string, string) {
		file := write(name, []byte(`{"secret":"`+i.Secret+`","passcode":"`+passcode+`"}`))
		return curl("-H", "Content-Type: application/json", "--data-binary", "@"+file,
			server.URL+"/v1/shared/"+scope.Tenant+"/"+scope.Partner+"/invitations/"+i.Invitation.ID+"/redeem")
	}
	first := issue
	reinviteBody, _ := json.Marshal(store.GuestRecoverInput{InvitationSeconds: 900})
	_, raw = exchangeAPIRequest(t, server, "POST", base+"/guests/"+issue.Guest.ID+"/reinvite", nil, as(inviterToken.Bytes, "reinvite-1"), reinviteBody, 201)
	if json.Unmarshal(raw, &issue) != nil || issue.Guest.ID != first.Guest.ID || issue.Invitation.Purpose != "invite" || issue.Invitation.ID == first.Invitation.ID {
		t.Fatal("same guest was not re-invited", string(raw))
	}
	if body, code := redeem("old-link.json", &first, first.Passcode); code != "410" || !strings.Contains(body, "invitation_used") {
		t.Fatalf("the old link still worked: %s %s", code, body)
	}
	wrong := "00000-00000"
	if wrong == issue.Passcode {
		wrong = "11111-11111"
	}
	if body, code := redeem("wrong.json", &issue, wrong); code != "401" || !strings.Contains(body, "invitation_passcode_rejected") {
		t.Fatalf("wrong passcode answered %s %s", code, body)
	}
	body, code := redeem("redeem.json", &issue, issue.Passcode)
	var credential GuestCredential
	if code != "201" || json.Unmarshal([]byte(body), &credential) != nil || len(credential.Credential) != 64 || credential.AccountID != issue.Guest.ID ||
		credential.Root != "/clients/acme" || credential.Tenant != scope.Tenant || credential.Purpose != "invite" {
		t.Fatalf("redeem answered %s %s", code, body)
	}
	if body, code = redeem("again.json", &issue, issue.Passcode); code != "410" || !strings.Contains(body, "invitation_used") {
		t.Fatalf("a second redemption answered %s %s", code, body)
	}
	header := func(name, token string) string {
		return write(name, []byte("Authorization: Bearer "+token+"\n"))
	}
	guestHeader := header("guest.header", credential.Credential)
	// The guest's "/" is its folder: it sees the statement and nothing else.
	if body, code = curl("-H", "@"+guestHeader, server.URL+base+"/namespace/file?path=/statement.csv"); code != "200" || body != string(statement) {
		t.Fatalf("guest download answered %s %q", code, body)
	}
	if body, code = curl("-H", "@"+guestHeader, server.URL+base+"/namespace/entries?path=/"); code != "200" || !strings.Contains(body, "statement.csv") || strings.Contains(body, "payroll") {
		t.Fatalf("guest listing answered %s %s", code, body)
	}
	if _, code = curl("-H", "@"+guestHeader, server.URL+base+"/namespace/file?path="+url.QueryEscape("/../internal/payroll.csv")); code == "200" {
		t.Fatal("the guest escaped its folder")
	}
	reply := []byte("invoice,status\nA-17,disputed\n")
	replyFile := write("reply.csv", reply)
	if body, code = curl("-X", "PUT", "-H", "@"+guestHeader, "-H", "Idempotency-Key: guest-reply", "-H", "X-File-Size: "+strconv.Itoa(len(reply)), "-H", "X-Content-SHA256: "+secure.Digest(reply),
		"--data-binary", "@"+replyFile, server.URL+base+"/namespace/file?path=/reply.csv"); code != "201" {
		t.Fatalf("guest upload answered %s %s", code, body)
	}
	_, raw = exchangeAPIRequest(t, server, "GET", base+"/namespace/file?path=/clients/acme/reply.csv", nil, as(admin.Bytes, ""), nil, 200)
	if !bytes.Equal(raw, reply) {
		t.Fatal("the guest's upload is not the exact bytes in the inviter's folder")
	}
	// A guest holds nothing beyond its folder: it cannot invite or delegate.
	exchangeAPIRequest(t, server, "POST", base+"/guests", nil, as([]byte(credential.Credential), "guest-invites"), inviteBody, 403)
	exchangeAPIRequest(t, server, "POST", base+"/guest-delegations", nil, as([]byte(credential.Credential), "guest-delegates"), delegation, 403)

	// Recovery: a new invitation whose redemption replaces the credential.
	recoverBody, _ := json.Marshal(store.GuestRecoverInput{InvitationSeconds: 900})
	_, raw = exchangeAPIRequest(t, server, "POST", base+"/guests/"+issue.Guest.ID+"/recover", nil, as(inviterToken.Bytes, "recover-1"), recoverBody, 201)
	var recovery store.GuestIssue
	if json.Unmarshal(raw, &recovery) != nil || recovery.Invitation.Purpose != "recover" || len(recovery.Secret) != 64 {
		t.Fatalf("recover: %s", raw)
	}
	body, code = redeem("recover.json", &recovery, recovery.Passcode)
	var renewed GuestCredential
	if code != "201" || json.Unmarshal([]byte(body), &renewed) != nil || renewed.Credential == credential.Credential || renewed.Purpose != "recover" {
		t.Fatalf("recovery redemption answered %s %s", code, body)
	}
	if _, code = curl("-H", "@"+guestHeader, server.URL+base+"/namespace/file?path=/statement.csv"); code != "401" {
		t.Fatalf("the replaced credential answered %s", code)
	}
	renewedHeader := header("renewed.header", renewed.Credential)
	if _, code = curl("-H", "@"+renewedHeader, server.URL+base+"/namespace/file?path=/statement.csv"); code != "200" {
		t.Fatalf("the recovered credential answered %s", code)
	}

	// Withdrawing the delegation stops the guest; granting it again resumes.
	exchangeAPIRequest(t, server, "POST", base+"/guest-delegations/"+inviterID+"/withdraw", nil, as(admin.Bytes, "withdraw-1"), nil, 200)
	if _, code = curl("-H", "@"+renewedHeader, server.URL+base+"/namespace/file?path=/statement.csv"); code != "401" {
		t.Fatalf("a guest without a delegation answered %s", code)
	}
	_, raw = exchangeAPIRequest(t, server, "GET", base+"/guests/"+issue.Guest.ID, nil, as(inviterToken.Bytes, ""), nil, 200)
	var suspended store.Guest
	if json.Unmarshal(raw, &suspended) != nil || suspended.Status != "suspended" {
		t.Fatalf("status without a delegation: %s", raw)
	}
	exchangeAPIRequest(t, server, "POST", base+"/guest-delegations", nil, as(admin.Bytes, "delegate-2"), delegation, 200)
	if _, code = curl("-H", "@"+renewedHeader, server.URL+base+"/namespace/file?path=/statement.csv"); code != "200" {
		t.Fatalf("a re-delegated guest answered %s", code)
	}

	// Revocation ends the guest at once.
	_, raw = exchangeAPIRequest(t, server, "POST", base+"/guests/"+issue.Guest.ID+"/revoke", nil, as(inviterToken.Bytes, "revoke-1"), nil, 200)
	var revoked store.GuestResult
	if json.Unmarshal(raw, &revoked) != nil || revoked.Guest.Status != "revoked" {
		t.Fatalf("revoke: %s", raw)
	}
	if _, code = curl("-H", "@"+renewedHeader, server.URL+base+"/namespace/file?path=/statement.csv"); code != "401" {
		t.Fatalf("a revoked guest answered %s", code)
	}
	if _, raw = exchangeAPIRequest(t, server, "POST", base+"/guests/"+issue.Guest.ID+"/revoke", nil, as(inviterToken.Bytes, "revoke-2"), nil, 409); !strings.Contains(string(raw), "guest_closed") {
		t.Fatalf("second revocation: %s", raw)
	}
	_, raw = exchangeAPIRequest(t, server, "GET", base+"/guests", nil, as(inviterToken.Bytes, ""), nil, 200)
	var overview store.GuestOverview
	if json.Unmarshal(raw, &overview) != nil || overview.Delegation == nil || len(overview.Guests) != 1 || overview.Guests[0].Status != "revoked" || len(overview.Guests[0].Invitations) != 3 {
		t.Fatalf("overview: %s", raw)
	}
	for _, secret := range []string{first.Secret, first.Passcode, issue.Secret, issue.Passcode, recovery.Secret, credential.Credential, renewed.Credential} {
		if strings.Contains(string(raw), secret) {
			t.Fatal("the overview disclosed a secret")
		}
	}
}

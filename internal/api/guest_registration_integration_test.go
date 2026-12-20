//go:build integration

package api

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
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

// TestGuestRegistrationOverHTTPSWithStockCurl has an inviter publish a
// sign-up form, a stranger holding only its link ask for access with the
// system's stock curl, the inviter approve, and the stranger redeem claim
// plus passcode for a credential that downloads and uploads in exactly the
// form's folder. A second request is declined, and a closed form refuses.
func TestGuestRegistrationOverHTTPSWithStockCurl(t *testing.T) {
	service, scope, admin, server := browserAPI(t, time.Minute)
	ctx := context.Background()
	base := "/v1/tenants/" + scope.Tenant + "/partners/" + scope.Partner
	shared := uint32(0o770)
	for _, dir := range []string{"/suppliers", "/suppliers/inbound", "/internal"} {
		command := store.PathCommand{Operation: "mkdir", Path: dir}
		if dir == "/suppliers/inbound" {
			command.Mode = &shared
		}
		if _, err := service.PathCommand(ctx, scope, "signup-mkdir"+strings.ReplaceAll(dir, "/", "-"), command); err != nil {
			t.Fatal(err)
		}
	}
	welcome := []byte("Upload your monthly invoices here.\n")
	file, _, err := service.Accept(ctx, scope, "signup-welcome", int64(len(welcome)), secure.Digest(welcome), bytes.NewReader(welcome))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = service.PathCommand(ctx, scope, "signup-welcome-publish", store.PathCommand{Operation: "publish", Path: "/suppliers/inbound/welcome.txt", FileID: file.ID}); err != nil {
		t.Fatal(err)
	}
	tokenPath := filepath.Join(t.TempDir(), "inviter")
	if err = secure.WriteToken(tokenPath); err != nil {
		t.Fatal(err)
	}
	inviterToken, err := secure.ReadSecret(tokenPath, 64)
	if err != nil {
		t.Fatal(err)
	}
	defer inviterToken.Close()
	inviterID := secure.NewID()
	if _, err = service.DB.ChangeAccount(ctx, scope, "create-signup-inviter", store.AccountCommand{Operation: "create", ID: inviterID, CredentialHash: secure.Digest(inviterToken.Bytes),
		Policy: &store.AccountPolicy{Label: "supplier desk", Root: "/", Permissions: []string{"read", "write", "list"}}}); err != nil {
		t.Fatal(err)
	}
	as := func(token []byte, key string) map[string]string {
		h := map[string]string{"Authorization": "Bearer " + string(token), "Content-Type": "application/json"}
		if key != "" {
			h["Idempotency-Key"] = key
		}
		return h
	}
	delegation, _ := json.Marshal(store.GuestDelegationInput{InviterID: inviterID, Folders: []string{"/suppliers/inbound"}, Permissions: []string{"list", "read", "write"}, MaxDays: 7, MaxGuests: 5})
	exchangeAPIRequest(t, server, "POST", base+"/guest-delegations", nil, as(admin.Bytes, "signup-delegate"), delegation, 200)

	// The inviter publishes a form; the link secret is shown once.
	form := store.GuestRegistrationFormInput{Label: "Supplier invoice uploads", Root: "/suppliers/inbound", Permissions: []string{"list", "write"},
		GuestSeconds: 3 * 86400, ExpiresInSeconds: 7 * 86400, MaxRequests: 10}
	formBody, _ := json.Marshal(form)
	bad := form
	bad.Permissions = []string{"list", "deliver"}
	badBody, _ := json.Marshal(bad)
	if _, raw := exchangeAPIRequest(t, server, "POST", base+"/guest-registration-forms", nil, as(inviterToken.Bytes, "publish-bad"), badBody, 400); !strings.Contains(string(raw), "invalid_registration") {
		t.Fatalf("a form granting deliver: %s", raw)
	}
	if _, raw := exchangeAPIRequest(t, server, "POST", base+"/guest-registration-forms", nil, as(admin.Bytes, "publish-admin"), formBody, 403); !strings.Contains(string(raw), "guest_not_delegated") {
		t.Fatalf("a form without a delegation: %s", raw)
	}
	_, raw := exchangeAPIRequest(t, server, "POST", base+"/guest-registration-forms", nil, as(inviterToken.Bytes, "publish-1"), formBody, 201)
	var issue store.GuestRegistrationFormIssue
	if json.Unmarshal(raw, &issue) != nil || len(issue.Secret) != 64 || issue.Form.Status != "open" {
		t.Fatalf("publish: %s", raw)
	}
	if _, raw = exchangeAPIRequest(t, server, "POST", base+"/guest-registration-forms", nil, as(inviterToken.Bytes, "publish-1"), formBody, 200); strings.Contains(string(raw), issue.Secret) {
		t.Fatal("a replay showed the link secret again")
	}

	// The stranger's side, with stock curl. Secrets travel through files.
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
	post := func(name, path string, body any) (string, string) {
		t.Helper()
		b, _ := json.Marshal(body)
		return curl("-H", "Content-Type: application/json", "--data-binary", "@"+write(name, b), server.URL+"/v1/shared/"+scope.Tenant+"/"+scope.Partner+path)
	}
	formPath := "/registration-forms/" + issue.Form.ID
	if body, code := post("view-wrong.json", formPath+"/view", registrationViewRequest{Secret: strings.Repeat("0", 64)}); code != "404" || !strings.Contains(body, "registration_form_not_found") {
		t.Fatalf("a wrong link answered %s %s", code, body)
	}
	body, code := post("view.json", formPath+"/view", registrationViewRequest{Secret: issue.Secret})
	var public store.PublicGuestRegistrationForm
	if code != "200" || json.Unmarshal([]byte(body), &public) != nil || public.Label != form.Label || public.GuestSeconds != form.GuestSeconds || strings.Contains(body, "/suppliers") || strings.Contains(body, inviterID) {
		t.Fatalf("view answered %s %s", code, body)
	}
	ask := registrationSubmitRequest{Secret: issue.Secret, Key: "dana-1", Name: "Dana Supplier", Email: "dana@supplier.example", Organization: "Supplier Ltd",
		Message: "Monthly invoices for the Acme account.\nThank you."}
	// A request without its proof of work, or with a proof made for
	// different content, is refused before any database work.
	if body, code = post("ask-unproven.json", formPath+"/requests", ask); code != "400" || !strings.Contains(body, "registration_proof_invalid") {
		t.Fatalf("an unproven request answered %s %s", code, body)
	}
	borrowed := ask
	solveSignupProof(time.Now(), issue.Form.ID, &borrowed)
	borrowed.Message = "A different message the proof was not made for."
	if body, code = post("ask-borrowed.json", formPath+"/requests", borrowed); code != "400" || !strings.Contains(body, "registration_proof_invalid") {
		t.Fatalf("a borrowed proof answered %s %s", code, body)
	}
	solveSignupProof(time.Now(), issue.Form.ID, &ask)
	badAsk := ask
	badAsk.Key, badAsk.Email = "dana-bad", "Dana <dana@supplier.example>"
	solveSignupProof(time.Now(), issue.Form.ID, &badAsk)
	if body, code = post("ask-bad.json", formPath+"/requests", badAsk); code != "400" || !strings.Contains(body, "invalid_registration") {
		t.Fatalf("a display-name email answered %s %s", code, body)
	}
	body, code = post("ask.json", formPath+"/requests", ask)
	var claim GuestRegistrationClaim
	if code != "201" || json.Unmarshal([]byte(body), &claim) != nil || len(claim.Claim) != 64 || claim.Replayed {
		t.Fatalf("ask answered %s %s", code, body)
	}
	if body, code = post("ask-again.json", formPath+"/requests", ask); code != "200" || strings.Contains(body, claim.Claim) || !strings.Contains(body, claim.RequestID) {
		t.Fatalf("a retried request answered %s %s", code, body)
	}
	statusPath := "/registration-requests/" + claim.RequestID + "/status"
	status := func(name, claimText string) (store.GuestRegistrationStatus, string) {
		t.Helper()
		body, code := post(name, statusPath, registrationStatusRequest{Claim: claimText})
		var s store.GuestRegistrationStatus
		if code == "200" && json.Unmarshal([]byte(body), &s) != nil {
			t.Fatalf("status body %s", body)
		}
		return s, code
	}
	if s, code := status("status-pending.json", claim.Claim); code != "200" || s.Status != "pending" || s.Invitation != nil {
		t.Fatalf("pending status answered %s %+v", code, s)
	}
	if _, code := status("status-wrong.json", strings.Repeat("a", 64)); code != "404" {
		t.Fatalf("a wrong claim answered %s", code)
	}

	// The inviter sees the request, never the claim.
	_, raw = exchangeAPIRequest(t, server, "GET", base+"/guest-registrations", nil, as(inviterToken.Bytes, ""), nil, 200)
	var overview store.GuestRegistrationOverview
	if json.Unmarshal(raw, &overview) != nil || !overview.Inviter || len(overview.Forms) != 1 || len(overview.Requests) != 1 || overview.Requests[0].Email != ask.Email ||
		overview.Requests[0].Message != ask.Message || overview.Forms[0].Pending != 1 || strings.Contains(string(raw), claim.Claim) || strings.Contains(string(raw), issue.Secret) {
		t.Fatalf("overview: %s", raw)
	}
	approve, _ := json.Marshal(store.GuestRegistrationApproveInput{InvitationSeconds: 3600})
	approvePath := base + "/guest-registration-requests/" + claim.RequestID + "/approve"
	if _, raw = exchangeAPIRequest(t, server, "POST", approvePath, nil, as(admin.Bytes, "approve-admin"), approve, 403); !strings.Contains(string(raw), "registration_not_inviter") {
		t.Fatalf("an account manager approved: %s", raw)
	}
	_, raw = exchangeAPIRequest(t, server, "POST", approvePath, nil, as(inviterToken.Bytes, "approve-1"), approve, 201)
	var approval store.GuestRegistrationApproval
	if json.Unmarshal(raw, &approval) != nil || len(approval.Passcode) != 11 || approval.Request.Status != "approved" || approval.Guest.Label != ask.Name ||
		approval.Guest.Root != "/suppliers/inbound" || strings.Contains(string(raw), claim.Claim) {
		t.Fatalf("approve: %s", raw)
	}
	if _, raw = exchangeAPIRequest(t, server, "POST", approvePath, nil, as(inviterToken.Bytes, "approve-1"), approve, 200); strings.Contains(string(raw), approval.Passcode) {
		t.Fatal("a replay showed the passcode again")
	}
	if _, raw = exchangeAPIRequest(t, server, "POST", approvePath, nil, as(inviterToken.Bytes, "approve-2"), approve, 409); !strings.Contains(string(raw), "registration_request_decided") {
		t.Fatalf("a second approval: %s", raw)
	}

	// The claim is now the invitation's link: claim plus passcode redeems.
	s, code := status("status-approved.json", claim.Claim)
	if code != "200" || s.Status != "approved" || s.Invitation == nil || s.Invitation.ID != approval.Invitation.ID || s.Invitation.Status != "pending" {
		t.Fatalf("approved status answered %s %+v", code, s)
	}
	body, code = post("redeem.json", "/invitations/"+s.Invitation.ID+"/redeem", invitationRequest{Secret: claim.Claim, Passcode: approval.Passcode})
	var credential GuestCredential
	if code != "201" || json.Unmarshal([]byte(body), &credential) != nil || len(credential.Credential) != 64 || credential.AccountID != approval.Guest.ID || credential.Root != "/suppliers/inbound" {
		t.Fatalf("redeem answered %s %s", code, body)
	}
	if s, code = status("status-redeemed.json", claim.Claim); code != "200" || s.Invitation == nil || s.Invitation.Status != "redeemed" {
		t.Fatalf("redeemed status answered %s %+v", code, s)
	}
	guestHeader := write("guest.header", []byte("Authorization: Bearer "+credential.Credential+"\n"))
	if body, code = curl("-H", "@"+guestHeader, server.URL+base+"/namespace/entries?path=/"); code != "200" || !strings.Contains(body, "welcome.txt") {
		t.Fatalf("guest listing answered %s %s", code, body)
	}
	if _, code = curl("-H", "@"+guestHeader, server.URL+base+"/namespace/file?path=/welcome.txt"); code != "403" {
		t.Fatalf("a list-and-write guest downloaded: %s", code)
	}
	invoice := []byte("invoice,amount\nS-9,410.00\n")
	if body, code = curl("-X", "PUT", "-H", "@"+guestHeader, "-H", "Idempotency-Key: dana-invoice", "-H", "X-File-Size: "+strconv.Itoa(len(invoice)), "-H", "X-Content-SHA256: "+secure.Digest(invoice),
		"--data-binary", "@"+write("invoice.csv", invoice), server.URL+base+"/namespace/file?path=/invoice.csv"); code != "201" {
		t.Fatalf("guest upload answered %s %s", code, body)
	}
	_, raw = exchangeAPIRequest(t, server, "GET", base+"/namespace/file?path=/suppliers/inbound/invoice.csv", nil, as(admin.Bytes, ""), nil, 200)
	if !bytes.Equal(raw, invoice) {
		t.Fatal("the guest's upload is not the exact bytes in the form's folder")
	}

	// A second stranger is declined by an account manager.
	other := registrationSubmitRequest{Secret: issue.Secret, Key: "eve-1", Name: "Eve Unknown", Email: "eve@unknown.example"}
	solveSignupProof(time.Now(), issue.Form.ID, &other)
	body, code = post("eve.json", formPath+"/requests", other)
	var eve GuestRegistrationClaim
	if code != "201" || json.Unmarshal([]byte(body), &eve) != nil {
		t.Fatalf("second ask answered %s %s", code, body)
	}
	exchangeAPIRequest(t, server, "POST", base+"/guest-registration-requests/"+eve.RequestID+"/decline", nil, as(admin.Bytes, "decline-eve"), nil, 200)
	exchangeAPIRequest(t, server, "POST", base+"/guest-registration-requests/"+eve.RequestID+"/approve", nil, as(inviterToken.Bytes, "approve-eve"), approve, 409)
	body, code = post("eve-status.json", "/registration-requests/"+eve.RequestID+"/status", registrationStatusRequest{Claim: eve.Claim})
	if code != "200" || !strings.Contains(body, `"status":"declined"`) || !strings.Contains(body, `"invitation":null`) {
		t.Fatalf("declined status answered %s %s", code, body)
	}

	// The proof of work stiffens with use: after eight accepted requests in
	// ten minutes the form asks for 17 bits, a proof of exactly 16 is
	// refused as too weak, and the same request solved to 17 is taken.
	for i := 0; i < 6; i++ {
		busy := registrationSubmitRequest{Secret: issue.Secret, Key: fmt.Sprintf("busy-%d", i), Name: fmt.Sprintf("Busy %d", i), Email: "busy@reader.example"}
		solveSignupProof(time.Now(), issue.Form.ID, &busy)
		if body, code = post(fmt.Sprintf("busy-%d.json", i), formPath+"/requests", busy); code != "201" {
			t.Fatalf("busy request %d answered %s %s", i, code, body)
		}
	}
	body, code = post("view-busy.json", formPath+"/view", registrationViewRequest{Secret: issue.Secret})
	if code != "200" || json.Unmarshal([]byte(body), &public) != nil || public.ProofBits != store.MinSignupProofBits+1 {
		t.Fatalf("the busy form's view answered %s %s", code, body)
	}
	weak := registrationSubmitRequest{Secret: issue.Secret, Key: "busy-weak", Name: "Weak Proof", Email: "weak@reader.example"}
	solveSignupProofWith(time.Now(), issue.Form.ID, &weak, store.MinSignupProofBits, true)
	if body, code = post("busy-weak.json", formPath+"/requests", weak); code != "400" || !strings.Contains(body, "registration_proof_too_weak") {
		t.Fatalf("a 16-bit proof on a busy form answered %s %s", code, body)
	}
	solveSignupProofWith(time.Now(), issue.Form.ID, &weak, store.MinSignupProofBits+1, false)
	if body, code = post("busy-strong.json", formPath+"/requests", weak); code != "201" {
		t.Fatalf("a 17-bit proof on a busy form answered %s %s", code, body)
	}

	// A closed form refuses to show itself or take requests.
	exchangeAPIRequest(t, server, "POST", base+"/guest-registration-forms/"+issue.Form.ID+"/close", nil, as(inviterToken.Bytes, "close-1"), nil, 200)
	if body, code = post("view-closed.json", formPath+"/view", registrationViewRequest{Secret: issue.Secret}); code != "410" || !strings.Contains(body, "registration_form_closed") {
		t.Fatalf("a closed form answered %s %s", code, body)
	}
	late := registrationSubmitRequest{Secret: issue.Secret, Key: "finn-1", Name: "Finn Late", Email: "finn@late.example"}
	solveSignupProof(time.Now(), issue.Form.ID, &late)
	if body, code = post("late.json", formPath+"/requests", late); code != "410" || !strings.Contains(body, "registration_form_closed") {
		t.Fatalf("a closed form took a request: %s %s", code, body)
	}
}

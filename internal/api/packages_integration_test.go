//go:build integration

package api

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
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

// TestGuestPackagesOverHTTPSWithStockCurl proposes a package under the
// administrator's authority, has a separate named approver approve its exact
// manifest, and retrieves each member with the system's stock curl: an
// independent client that sees only this package's list.
func TestGuestPackagesOverHTTPSWithStockCurl(t *testing.T) {
	service, scope, admin, server := browserAPI(t, time.Minute)
	ctx := context.Background()
	base := "/v1/tenants/" + scope.Tenant + "/partners/" + scope.Partner
	put := func(name string, content []byte) *store.File {
		t.Helper()
		file, _, err := service.Accept(ctx, scope, "package-source-"+name, int64(len(content)), secure.Digest(content), bytes.NewReader(content))
		if err != nil {
			t.Fatal(err)
		}
		if _, err = service.PathCommand(ctx, scope, "package-publish-"+name, store.PathCommand{Operation: "publish", Path: "/" + name, FileID: file.ID}); err != nil {
			t.Fatal(err)
		}
		return file
	}
	large := make([]byte, 3<<20+17)
	secure.FillRandom(large)
	small := []byte("carrier,pallets\nacme,4\n")
	first, second := put("freight.bin", large), put("manifest.csv", small)

	// A separate approver: read, inspect and workflow_approve, no deliver.
	tokenPath := filepath.Join(t.TempDir(), "approver")
	if err := secure.WriteToken(tokenPath); err != nil {
		t.Fatal(err)
	}
	approverToken, err := secure.ReadSecret(tokenPath, 64)
	if err != nil {
		t.Fatal(err)
	}
	defer approverToken.Close()
	approverID := secure.NewID()
	if _, err = service.DB.ChangeAccount(ctx, scope, "create-package-approver", store.AccountCommand{Operation: "create", ID: approverID, CredentialHash: secure.Digest(approverToken.Bytes),
		Policy: &store.AccountPolicy{Label: "package approver", Root: "/", Permissions: []string{"read", "list", "inspect", "workflow_approve"}}}); err != nil {
		t.Fatal(err)
	}
	as := func(token []byte, key string) map[string]string {
		h := map[string]string{"Authorization": "Bearer " + string(token), "Content-Type": "application/json"}
		if key != "" {
			h["Idempotency-Key"] = key
		}
		return h
	}
	input := store.PackageInput{Recipient: "Acme receiving desk", ReviewerID: approverID, ExpiresInSeconds: 3600, MaxDownloads: 1,
		Files: []store.PackageFile{{FileID: first.ID, FileName: "freight.bin"}, {FileID: second.ID, FileName: "manifest.csv"}}}
	body, _ := json.Marshal(input)
	_, raw := exchangeAPIRequest(t, server, "POST", base+"/packages", nil, as(admin.Bytes, "package-1"), body, 201)
	var issue store.PackageIssue
	if json.Unmarshal(raw, &issue) != nil || len(issue.Secret) != 64 || len(issue.Passcode) != 11 || issue.Package.Status != "awaiting_approval" || issue.Package.MemberCount != 2 {
		t.Fatalf("issue: %s", raw)
	}
	if _, raw = exchangeAPIRequest(t, server, "POST", base+"/packages", nil, as(admin.Bytes, "package-1"), body, 200); strings.Contains(string(raw), issue.Secret) || strings.Contains(string(raw), issue.Passcode) {
		t.Fatal("a replay showed the secrets again")
	}
	self := input
	identity, err := service.DB.Identity(ctx, scope)
	if err != nil {
		t.Fatal(err)
	}
	self.ReviewerID = identity.Actor
	selfBody, _ := json.Marshal(self)
	if _, raw = exchangeAPIRequest(t, server, "POST", base+"/packages", nil, as(admin.Bytes, "package-self"), selfBody, 422); !strings.Contains(string(raw), "package_reviewer_not_eligible") {
		t.Fatalf("self review: %s", raw)
	}
	exchangeAPIRequest(t, server, "POST", base+"/packages", nil, as(admin.Bytes, "package-extra"), append(body[:len(body)-1:len(body)-1], []byte(`,"extra":1}`)...), 400)
	exchangeAPIRequest(t, server, "POST", base+"/packages", nil, as(approverToken.Bytes, "package-approver"), body, 403)

	// The recipient side, with stock curl. Secrets go through files.
	dir := t.TempDir()
	ca := filepath.Join(dir, "ca.pem")
	if err = os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	write := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	curl := func(work string, args ...string) string {
		t.Helper()
		cmd := exec.Command("curl", append([]string{"--silent", "--show-error", "--cacert", ca, "--max-time", "20"}, args...)...)
		cmd.Dir = work
		var out, errOut bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &errOut
		if err := cmd.Run(); err != nil {
			t.Fatalf("curl: %v %s", err, errOut.String())
		}
		return out.String()
	}
	packaged := "/v1/shared/" + scope.Tenant + "/" + scope.Partner + "/packages/" + issue.Package.ID
	contentsBody := write("contents.json", `{"secret":"`+issue.Secret+`","passcode":"`+issue.Passcode+`"}`)
	status := func(path, file string) string {
		return curl(dir, "--output", "/dev/null", "--write-out", "%{http_code}", "-H", "Content-Type: application/json", "--data-binary", "@"+file, server.URL+path)
	}
	if code := status(packaged+"/contents", contentsBody); code != "409" {
		t.Fatalf("a pending package answered %s", code)
	}

	// Only the named approver decides, and only on the exact manifest.
	decide := func(token []byte, key, action, manifest string, want int) []byte {
		t.Helper()
		b, _ := json.Marshal(store.PackageDecision{ManifestSHA256: manifest})
		_, raw := exchangeAPIRequest(t, server, "POST", base+"/packages/"+issue.Package.ID+"/"+action, nil, as(token, key), b, want)
		return raw
	}
	decide(admin.Bytes, "self-approve", "approve", issue.Package.ManifestSHA256, 404)
	if raw = decide(approverToken.Bytes, "approve-stale", "approve", secure.Digest([]byte("another list")), 409); !strings.Contains(string(raw), "package_manifest_changed") {
		t.Fatalf("stale manifest: %s", raw)
	}
	_, raw = exchangeAPIRequest(t, server, "GET", base+"/packages", nil, as(approverToken.Bytes, ""), nil, 200)
	var list struct {
		Packages []store.Package `json:"packages"`
	}
	if json.Unmarshal(raw, &list) != nil || len(list.Packages) != 1 || list.Packages[0].Role != "reviewer" {
		t.Fatalf("approver list: %s", raw)
	}
	_, raw = exchangeAPIRequest(t, server, "GET", base+"/packages/"+issue.Package.ID, nil, as(approverToken.Bytes, ""), nil, 200)
	var reviewed store.Package
	if json.Unmarshal(raw, &reviewed) != nil || len(reviewed.Members) != 2 || reviewed.Members[0].FileSHA256 != first.SHA256 {
		t.Fatalf("approver detail: %s", raw)
	}
	raw = decide(approverToken.Bytes, "approve-1", "approve", reviewed.ManifestSHA256, 200)
	var approved store.PackageResult
	if json.Unmarshal(raw, &approved) != nil || approved.Package.Status != "available" {
		t.Fatalf("approve: %s", raw)
	}
	decide(approverToken.Bytes, "reject-after", "reject", reviewed.ManifestSHA256, 409)

	// The recipient reads this package's list, then saves each member.
	var contents store.PackageContents
	if out := curl(dir, "--fail-with-body", "-H", "Content-Type: application/json", "--data-binary", "@"+contentsBody, server.URL+packaged+"/contents"); json.Unmarshal([]byte(out), &contents) != nil ||
		len(contents.Members) != 2 || contents.Members[0].FileName != "freight.bin" || contents.Members[1].FileSHA256 != second.SHA256 || contents.Members[1].DownloadsRemaining != 1 {
		t.Fatalf("contents: %s", out)
	}
	if code := status(packaged+"/retrievals", write("member9.json", `{"secret":"`+issue.Secret+`","passcode":"`+issue.Passcode+`","member":9}`)); code != "404" {
		t.Fatalf("member 9 answered %s", code)
	}
	header := write("secret.header", shareSecretHeader+": "+issue.Secret+"\n")
	saveDir := filepath.Join(dir, "saved")
	if err = os.Mkdir(saveDir, 0700); err != nil {
		t.Fatal(err)
	}
	var lastTicket string
	for member, want := range map[int][]byte{1: large, 2: small} {
		admitBody := write("admit-"+strconv.Itoa(member)+".json", `{"secret":"`+issue.Secret+`","passcode":"`+strings.ToLower(issue.Passcode)+`","member":`+strconv.Itoa(member)+`}`)
		var admitted PackageAdmission
		if out := curl(dir, "--fail-with-body", "-H", "Content-Type: application/json", "--data-binary", "@"+admitBody, server.URL+packaged+"/retrievals"); json.Unmarshal([]byte(out), &admitted) != nil ||
			admitted.Member.Ordinal != member || admitted.Member.DownloadsRemaining != 0 || admitted.TicketSeconds != 60 || !strings.HasPrefix(admitted.Download, packaged+"/retrievals/") {
			t.Fatalf("admission %d: %s", member, out)
		}
		curl(saveDir, "--fail", "-H", "@"+header, "--remote-name", "--remote-header-name", server.URL+admitted.Download)
		saved, err := os.ReadFile(filepath.Join(saveDir, admitted.Member.FileName))
		if err != nil || !bytes.Equal(saved, want) {
			t.Fatal("curl did not save the exact member bytes under its package name", member, err)
		}
		if code := status(packaged+"/retrievals", admitBody); code != "410" {
			t.Fatalf("member %d past its limit answered %s", member, code)
		}
		lastTicket = admitted.Download
	}
	if out := curl(dir, "-H", "@"+header, "--write-out", "%{http_code}", "--output", "/dev/null", server.URL+lastTicket); out != "410" {
		t.Fatalf("ticket reuse answered %s", out)
	}
	// This package's secret opens nothing else.
	other := "/v1/shared/" + scope.Tenant + "/" + scope.Partner + "/packages/" + secure.NewID()
	if code := status(other+"/contents", contentsBody); code != "404" {
		t.Fatalf("another package answered %s", code)
	}
	if code := status(packaged+"/contents", write("wrong.json", `{"secret":"`+issue.Secret+`","passcode":"AAAAA-AAAAA"}`)); code != "401" {
		t.Fatalf("wrong passcode answered %s", code)
	}
	if code := curl(dir, "--output", "/dev/null", "--write-out", "%{http_code}", "-H", "@"+header, server.URL+base+"/packages"); code != "401" {
		t.Fatalf("a package secret reached the sender's routes: %s", code)
	}

	// The sender's record: two completed retrievals with exact byte counts.
	_, raw = exchangeAPIRequest(t, server, "GET", base+"/packages/"+issue.Package.ID, nil, as(admin.Bytes, ""), nil, 200)
	var sent store.Package
	if json.Unmarshal(raw, &sent) != nil || sent.Role != "sender" || sent.Downloads != 2 || len(sent.Retrievals) != 2 || sent.Status != "used_up" {
		t.Fatalf("sender status: %s", raw)
	}
	for _, r := range sent.Retrievals {
		if r.State != "completed" || r.BytesSent != []int64{0, int64(len(large)), int64(len(small))}[r.Member] {
			t.Fatalf("retrieval: %+v", r)
		}
	}
	// Only the sender recalls; afterwards the list is closed too.
	_, raw = exchangeAPIRequest(t, server, "POST", base+"/packages/"+issue.Package.ID+"/recall", nil, map[string]string{"Authorization": "Bearer " + string(approverToken.Bytes), "Idempotency-Key": "approver-recall"}, nil, 403)
	exchangeAPIRequest(t, server, "POST", base+"/packages/"+issue.Package.ID+"/recall", nil, map[string]string{"Authorization": "Bearer " + string(admin.Bytes), "Idempotency-Key": "recall-1"}, nil, 200)
	if code := status(packaged+"/contents", contentsBody); code != "410" {
		t.Fatalf("a recalled package answered %s", code)
	}
}

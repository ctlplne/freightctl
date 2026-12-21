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
	"strings"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
)

// TestPackageTwoApproverRuleOverHTTPS sets a partner's package approval
// rule over HTTPS and walks a two-approver package: refused with one
// approver, signed but shut after the first approval, opened by the other
// approver's approval, while stock curl, as the recipient, finds it shut
// and then open. A package proposed under the one-approver rule can no
// longer be approved once the rule needs two. Every answer is checked
// against the packages contract.
func TestPackageTwoApproverRuleOverHTTPS(t *testing.T) {
	service, scope, admin, server := browserAPI(t, time.Minute)
	ctx := context.Background()
	base := "/v1/tenants/" + scope.Tenant + "/partners/" + scope.Partner
	content := []byte("carrier,pallets\nacme,4\n")
	file, _, err := service.Accept(ctx, scope, "rule-source", int64(len(content)), secure.Digest(content), bytes.NewReader(content))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = service.PathCommand(ctx, scope, "rule-publish", store.PathCommand{Operation: "publish", Path: "/manifest.csv", FileID: file.ID}); err != nil {
		t.Fatal(err)
	}
	approver := func(label string) (string, []byte) {
		t.Helper()
		token := filepath.Join(t.TempDir(), label)
		if err := secure.WriteToken(token); err != nil {
			t.Fatal(err)
		}
		secret, err := secure.ReadSecret(token, 64)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(secret.Close)
		id := secure.NewID()
		if _, err = service.DB.ChangeAccount(ctx, scope, "create-"+label, store.AccountCommand{Operation: "create", ID: id, CredentialHash: secure.Digest(secret.Bytes),
			Policy: &store.AccountPolicy{Label: label, Root: "/", Permissions: []string{"read", "list", "inspect", "workflow_approve"}}}); err != nil {
			t.Fatal(err)
		}
		return id, secret.Bytes
	}
	aliceID, alice := approver("alice")
	bobID, bob := approver("bob")
	as := func(token []byte, key string) map[string]string {
		h := map[string]string{"Authorization": "Bearer " + string(token), "Content-Type": "application/json"}
		if key != "" {
			h["Idempotency-Key"] = key
		}
		return h
	}
	propose := func(key, second string, want int) (store.PackageIssue, string) {
		t.Helper()
		body, _ := json.Marshal(store.PackageInput{Recipient: "Acme receiving desk", ReviewerID: aliceID, SecondReviewerID: second, ExpiresInSeconds: 3600, MaxDownloads: 1,
			Files: []store.PackageFile{{FileID: file.ID, FileName: "manifest.csv"}}})
		_, raw := exchangeAPIRequest(t, server, "POST", base+"/packages", nil, as(admin.Bytes, key), body, want)
		var issue store.PackageIssue
		if want == 201 && (json.Unmarshal(raw, &issue) != nil || issue.Package.ID == "") {
			t.Fatalf("proposal: %s", raw)
		}
		return issue, string(raw)
	}
	decide := func(who []byte, key string, p store.PackageIssue, want int) (store.Package, string) {
		t.Helper()
		body, _ := json.Marshal(store.PackageDecision{ManifestSHA256: p.Package.ManifestSHA256})
		_, raw := exchangeAPIRequest(t, server, "POST", base+"/packages/"+p.Package.ID+"/approve", nil, as(who, key), body, want)
		var result store.PackageResult
		if want == 200 && json.Unmarshal(raw, &result) != nil {
			t.Fatalf("decision: %s", raw)
		}
		return result.Package, string(raw)
	}
	rule := func(token []byte, key string, expected int64, approvers, want int) string {
		t.Helper()
		body, _ := json.Marshal(store.PackageApprovalPolicyInput{ExpectedRevision: expected, Approvers: approvers})
		_, raw := exchangeAPIRequest(t, server, "POST", base+"/packages/approval-rule", nil, as(token, key), body, want)
		return string(raw)
	}

	// The default rule, read by anyone in the partner.
	if _, raw := exchangeAPIRequest(t, server, "GET", base+"/packages/approval-rule", nil, as(alice, ""), nil, 200); strings.TrimSpace(string(raw)) != `{"revision":0,"approvers":1}` {
		t.Fatalf("default rule: %s", raw)
	}
	single, _ := propose("single", "", 201)

	// Only an account manager changes it, naming the revision read.
	if raw := rule(alice, "alice-rule", 0, 2, 403); !strings.Contains(raw, "permission_denied") {
		t.Fatalf("an approver set the rule: %s", raw)
	}
	if raw := rule(admin.Bytes, "three", 0, 3, 400); !strings.Contains(raw, "invalid_package_approval_rule") {
		t.Fatalf("three approvers: %s", raw)
	}
	if raw := rule(admin.Bytes, "stale", 1, 2, 409); !strings.Contains(raw, "revision_conflict") {
		t.Fatalf("stale revision: %s", raw)
	}
	if raw := rule(admin.Bytes, "two", 0, 2, 200); !strings.Contains(raw, `"policy":{"revision":1,"approvers":2}`) {
		t.Fatalf("two approvers: %s", raw)
	}
	if _, raw := decide(alice, "approve-single", single, 409); !strings.Contains(raw, "package_approval_rule_changed") {
		t.Fatalf("a one-approver package approved under the two-approver rule: %s", raw)
	}
	if _, raw := propose("one-named", "", 409); !strings.Contains(raw, "package_second_approver_required") {
		t.Fatalf("one approver under the two-approver rule: %s", raw)
	}
	pair, _ := propose("pair", bobID, 201)
	if pair.Package.ApprovalsRequired != 2 || pair.Package.SecondReviewerID != bobID {
		t.Fatalf("two-approver package: %+v", pair.Package)
	}

	// The recipient, with stock curl: shut after one approval, open after
	// both.
	dir := t.TempDir()
	ca := filepath.Join(dir, "ca.pem")
	if err = os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	contents := filepath.Join(dir, "contents.json")
	if err = os.WriteFile(contents, []byte(`{"secret":"`+pair.Secret+`","passcode":"`+pair.Passcode+`"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	recipient := func() string {
		t.Helper()
		cmd := exec.Command("curl", "--silent", "--show-error", "--cacert", ca, "--max-time", "20", "--output", "/dev/null", "--write-out", "%{http_code}",
			"-H", "Content-Type: application/json", "--data-binary", "@"+contents, server.URL+"/v1/shared/"+scope.Tenant+"/"+scope.Partner+"/packages/"+pair.Package.ID+"/contents")
		out, err := cmd.Output()
		if err != nil {
			t.Fatal("curl", err)
		}
		return string(out)
	}
	signed, _ := decide(alice, "alice-signs", pair, 200)
	if signed.State != "pending" || signed.Status != "awaiting_approval" || signed.FirstApproverID != aliceID {
		t.Fatalf("first approval: %+v", signed)
	}
	if code := recipient(); code != "409" {
		t.Fatalf("the recipient opened a package after one of two approvals: %s", code)
	}
	if _, raw := decide(alice, "alice-again", pair, 409); !strings.Contains(raw, "package_awaiting_other_approver") {
		t.Fatalf("one approver approved twice: %s", raw)
	}
	opened, _ := decide(bob, "bob-opens", pair, 200)
	if opened.State != "active" || opened.Status != "available" {
		t.Fatalf("second approval: %+v", opened)
	}
	if code := recipient(); code != "200" {
		t.Fatalf("the recipient could not open a package both approved: %s", code)
	}
}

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

// Over HTTPS an account manager pauses the partner's automation, reads the
// drain count, and resumes from a browser session; an ordinary account sees
// whether automation is paused but not the count, and cannot change it.
func TestPartnerAutomationPauseAndDrainOverHTTPS(t *testing.T) {
	service, scope, credential, server := browserAPI(t, time.Minute)
	ctx := context.Background()
	cookie, csrf := loginBrowser(t, server, scope, credential)
	prefix := "/v1/tenants/" + scope.Tenant + "/partners/" + scope.Partner + "/automation"
	manager := func(key string) map[string]string {
		headers := map[string]string{"Authorization": "Bearer " + string(credential.Bytes)}
		if key != "" {
			headers["Idempotency-Key"] = key
		}
		return headers
	}
	var status store.PartnerAutomation
	read := func(headers map[string]string) {
		t.Helper()
		status = store.PartnerAutomation{}
		if _, raw := browserRequest(t, server, "GET", prefix, nil, headers, "", 200); json.Unmarshal(raw, &status) != nil {
			t.Fatal("status", string(raw))
		}
	}
	read(manager(""))
	if status.Paused || status.Pause != nil || !status.ManagerView || status.Drain == nil || !status.Drain.Drained {
		t.Fatalf("before any pause %+v", status)
	}
	var pause store.AutomationPause
	_, raw := browserRequest(t, server, "POST", prefix+"/pause", nil, manager("https-pause"), `{"reason":"acme cut-over"}`, 201)
	if json.Unmarshal(raw, &pause) != nil || !pause.InForceNow || pause.Reason != "acme cut-over" || pause.ID != store.AutomationPauseID(scope.Tenant, scope.Partner, "https-pause") {
		t.Fatal("paused", string(raw))
	}
	if _, raw = browserRequest(t, server, "POST", prefix+"/pause", nil, manager("https-pause-2"), `{"reason":"second"}`, 409); !strings.Contains(string(raw), "operation_state_conflict") {
		t.Fatal("a second pause", string(raw))
	}
	for name, request := range map[string]struct{ key, body string }{
		"no key":           {"", `{"reason":"x"}`},
		"no reason":        {"https-pause-bad", `{"reason":""}`},
		"a line break":     {"https-pause-bad", `{"reason":"a\nb"}`},
		"an unknown field": {"https-pause-bad", `{"reason":"x","scope":"all"}`},
	} {
		if _, raw = browserRequest(t, server, "POST", prefix+"/pause", nil, manager(request.key), request.body, 400); !strings.Contains(string(raw), "invalid_automation_pause") {
			t.Fatal(name, string(raw))
		}
	}
	read(manager(""))
	if !status.Paused || status.Pause == nil || status.Pause.ID != pause.ID || status.Drain == nil {
		t.Fatalf("while paused %+v", status)
	}

	// An ordinary account sees the pause, not the count, and changes nothing.
	tokenPath := filepath.Join(t.TempDir(), "operator")
	if err := secure.WriteToken(tokenPath); err != nil {
		t.Fatal(err)
	}
	token, err := secure.ReadSecret(tokenPath, 64)
	if err != nil {
		t.Fatal(err)
	}
	defer token.Close()
	if _, err = service.DB.ChangeAccount(ctx, scope, "automation-operator", store.AccountCommand{Operation: "create", ID: secure.NewID(), CredentialHash: secure.Digest(token.Bytes),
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
	read(operator(""))
	if !status.Paused || status.Pause == nil || status.ManagerView || status.Drain != nil {
		t.Fatalf("the operator's view %+v", status)
	}
	browserRequest(t, server, "POST", prefix+"/pause", nil, operator("operator-pause"), `{"reason":"x"}`, 403)
	browserRequest(t, server, "POST", prefix+"/pauses/"+pause.ID+"/resume", nil, operator("operator-resume"), "", 403)

	// The manager resumes from the browser.
	browserHeaders := map[string]string{"Origin": server.URL, "X-CSRF-Token": csrf, "Idempotency-Key": "browser-resume"}
	var resumed store.AutomationPause
	if _, raw = browserRequest(t, server, "POST", prefix+"/pauses/"+pause.ID+"/resume", cookie, browserHeaders, "", 200); json.Unmarshal(raw, &resumed) != nil ||
		resumed.InForceNow || resumed.ResumedAt == nil {
		t.Fatal("resumed", string(raw))
	}
	browserRequest(t, server, "POST", prefix+"/pauses/"+secure.NewID()+"/resume", cookie, browserHeaders, "", 404)
	read(operator(""))
	if status.Paused || status.Pause == nil || status.Pause.ResumedAt == nil {
		t.Fatalf("after resuming %+v", status)
	}
}

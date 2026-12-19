//go:build integration

package api

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
)

// TestPartnerConfigurationOverHTTPSAppliesOnlyTheReviewedPlan plans and
// applies a partner configuration over real HTTPS on real PostgreSQL: a
// reader is refused, a broken file is refused with a detail naming what is
// wrong, an unreviewed digest changes nothing, the reviewed plan makes
// every change once and leaves nothing pending, and the same review cannot
// be applied twice.
func TestPartnerConfigurationOverHTTPSAppliesOnlyTheReviewedPlan(t *testing.T) {
	service, scope, admin, server := browserAPI(t, time.Minute)
	base := "/v1/tenants/" + scope.Tenant + "/partners/" + scope.Partner + "/configuration/"
	headers := func(token []byte) map[string]string {
		return map[string]string{"Authorization": "Bearer " + string(token), "Content-Type": "application/json"}
	}
	call := func(token []byte, route string, body string, want int) map[string]any {
		t.Helper()
		_, out := exchangeAPIRequest(t, server, "POST", base+route, nil, headers(token), []byte(body), want)
		var decoded map[string]any
		if err := json.Unmarshal(out, &decoded); err != nil {
			t.Fatalf("%s answered %d with non-JSON", route, want)
		}
		return decoded
	}
	reader := []byte(secure.Digest([]byte("partner configuration reader " + secure.NewID())))
	readerID := secure.NewID()
	if _, err := service.DB.ChangeAccount(t.Context(), scope, "config-https-reader", store.AccountCommand{Operation: "create", ID: readerID, CredentialHash: secure.Digest(reader),
		Policy: &store.AccountPolicy{Label: "reader", Root: "/", Permissions: []string{"read", "list"}}}); err != nil {
		t.Fatal(err)
	}
	templateID := secure.NewID()
	config := `{"schema":"freightctl-partner-config/v1",
 "folders":[{"path":"/partners","mode":"0750"},{"path":"/partners/eu","mode":"0770"}],
 "account_templates":[{"id":"` + templateID + `","label":"Supplier","namespace_root":"/partners","home_folders":true,"permissions":["list","read","write"],"lifetime_days":30}],
 "retention":{"minimum_seconds":0,"expire_after_seconds":7776000},
 "account_inactivity":{"inactive_days":45},
 "branding":{"display_name":"Acme Logistics","accent":"#176249","message":""}}`
	if out := call(reader, "plan", config, 403); out["error"] != "permission_denied" {
		t.Fatal("reader", out)
	}
	for name, c := range map[string]struct{ body, detail string }{
		"an orphan folder":            {strings.Replace(config, `{"path":"/partners","mode":"0750"},`, "", 1), "parent /partners neither exists"},
		"a bad mode":                  {strings.Replace(config, `"0770"`, `"0778"`, 1), `mode "0778"`},
		"another schema":              {strings.Replace(config, "/v1", "/v9", 1), "schema must be"},
		"a pale accent":               {strings.Replace(config, "#176249", "#eeeeee", 1), "branding"},
		"a rule that forgot its days": {strings.Replace(config, `{"inactive_days":45}`, `{}`, 1), "inactive_days"},
		"a five-day rule":             {strings.Replace(config, `{"inactive_days":45}`, `{"inactive_days":5}`, 1), "account_inactivity: inactive_days 7 to 3650"},
	} {
		if out := call(admin.Bytes, "plan", c.body, 400); out["error"] != "invalid_partner_configuration" || !strings.Contains(out["detail"].(string), c.detail) {
			t.Fatalf("%s: %v", name, out)
		}
	}
	plan := call(admin.Bytes, "plan", config, 200)
	if plan["pending"] != float64(6) {
		t.Fatal("plan", plan)
	}
	reviewed := plan["plan_sha256"].(string)
	apply := func(digest string) string {
		return `{"configuration":` + config + `,"plan_sha256":"` + digest + `"}`
	}
	if out := call(admin.Bytes, "apply", apply(strings.Repeat("0", 64)), 409); out["error"] != "plan_changed" {
		t.Fatal("an unreviewed digest", out)
	}
	if _, err := service.StatPath(t.Context(), scope, "/partners"); err == nil {
		t.Fatal("an unreviewed digest made a folder")
	}
	if out := call(admin.Bytes, "apply", `{"configuration":`+config+`,"plan_sha256":"`+reviewed+`","force":true}`, 400); out["error"] != "invalid_partner_configuration" {
		t.Fatal("an unknown apply field", out)
	}
	if out := call(reader, "apply", apply(reviewed), 403); out["error"] != "permission_denied" {
		t.Fatal("a reader applied", out)
	}
	done := call(admin.Bytes, "apply", apply(reviewed), 200)
	if done["pending_after"] != float64(0) || len(done["report"].(map[string]any)["outcomes"].([]any)) != 6 {
		t.Fatal("apply", done)
	}
	if e, err := service.StatPath(t.Context(), scope, "/partners/eu"); err != nil || e.Mode != 0o770 {
		t.Fatal("folder", err, e)
	}
	if templates, err := service.DB.AccountTemplates(t.Context(), scope); err != nil || len(templates) != 1 || templates[0].ID != templateID {
		t.Fatal("template", err, templates)
	}
	if rule, _, err := service.DB.AccountInactivity(t.Context(), scope, 0); err != nil || rule.InactiveDays == nil || *rule.InactiveDays != 45 || rule.Revision != 1 {
		t.Fatal("unused-account rule", err, rule)
	}
	if out := call(admin.Bytes, "apply", apply(reviewed), 409); out["error"] != "plan_changed" {
		t.Fatal("the same review applied twice", out)
	}
	if again := call(admin.Bytes, "plan", config, 200); again["pending"] != float64(0) || again["plan_sha256"] != done["plan_sha256_after"] {
		t.Fatal("the plan after applying", again)
	}

	// The same file with a group, and a folder that names it.
	groupID := secure.NewID()
	grouped := strings.Replace(strings.Replace(config, `{"path":"/partners/eu","mode":"0770"}`, `{"path":"/partners/eu","mode":"0770","group_id":"`+groupID+`"}`, 1),
		`"folders":`, `"account_groups":[{"id":"`+groupID+`","label":"EU suppliers","members":["`+readerID+`"]}],"folders":`, 1)
	gplan := call(admin.Bytes, "plan", grouped, 200)
	if gplan["pending"] != float64(2) {
		t.Fatal("group plan", gplan)
	}
	if gdone := call(admin.Bytes, "apply", `{"configuration":`+grouped+`,"plan_sha256":"`+gplan["plan_sha256"].(string)+`"}`, 200); gdone["pending_after"] != float64(0) {
		t.Fatal("group apply", gdone)
	}
	if e, err := service.StatPath(t.Context(), scope, "/partners/eu"); err != nil || e.Group != groupID || e.Mode != 0o770 {
		t.Fatal("the folder does not name the declared group", err, e)
	}

	// The group's own, stricter unused-accounts rule, declared on the group:
	// one more change, made after the group; out-of-range days are refused
	// by name before anything is planned.
	ruled := strings.Replace(grouped, `"members":["`+readerID+`"]}`, `"members":["`+readerID+`"],"account_inactivity":{"inactive_days":30}}`, 1)
	if bad := call(admin.Bytes, "plan", strings.Replace(ruled, `"account_inactivity":{"inactive_days":30}`, `"account_inactivity":{"inactive_days":5}`, 1), 400); !strings.Contains(fmt.Sprint(bad), "account_inactivity inactive_days 7 to 3650") {
		t.Fatal("a five-day group rule", bad)
	}
	rplan := call(admin.Bytes, "plan", ruled, 200)
	changes := rplan["changes"].([]any)
	if rplan["pending"] != float64(1) {
		t.Fatal("group rule plan", rplan)
	}
	found := false
	for _, c := range changes {
		if m := c.(map[string]any); m["resource"] == "account_group_inactivity" && m["key"] == groupID && m["action"] == "create" {
			found = true
		}
	}
	if !found {
		t.Fatal("the plan does not name the group's rule", rplan)
	}
	if rdone := call(admin.Bytes, "apply", `{"configuration":`+ruled+`,"plan_sha256":"`+rplan["plan_sha256"].(string)+`"}`, 200); rdone["pending_after"] != float64(0) {
		t.Fatal("group rule apply", rdone)
	}
	if rule, _, err := service.DB.AccountGroupInactivity(t.Context(), scope, groupID, 0); err != nil || rule.InactiveDays == nil || *rule.InactiveDays != 30 || rule.Revision != 1 {
		t.Fatal("the group's rule after apply", err, rule)
	}
}

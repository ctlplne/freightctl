package main

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/ctlplne/freightctl/internal/store"
)

// A binding fills exactly the fields the export says the destination must
// fill: all of them, nothing else, and never through a recorded value.
func TestBindFieldsFillsOnlyWhatTheExportAsksFor(t *testing.T) {
	template := store.AccountCommand{Operation: "create", Policy: &store.AccountPolicy{Label: "Clerk", Permissions: []string{}}}
	required := []string{"account_id", "policy.namespace_root", "policy.permissions", "--new-token-file"}
	values := func() map[string]json.RawMessage {
		return map[string]json.RawMessage{"account_id": json.RawMessage(`"33333333-3333-4333-8333-333333333333"`),
			"policy.namespace_root": json.RawMessage(`"/clerks"`), "policy.permissions": json.RawMessage(`["list","read"]`),
			"--new-token-file": json.RawMessage(`".private/clerk.token"`)}
	}
	var got store.AccountCommand
	if err := bindFields(template, required, values(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Operation != "create" || got.ID != "33333333-3333-4333-8333-333333333333" || got.Policy.Root != "/clerks" || got.Policy.Label != "Clerk" ||
		!reflect.DeepEqual(got.Policy.Permissions, []string{"list", "read"}) || got.CredentialHash != "" {
		t.Fatalf("bound %+v %+v", got, got.Policy)
	}
	if template.ID != "" || template.Policy.Root != "" {
		t.Fatal("binding changed the template")
	}
	for name, change := range map[string]func(map[string]json.RawMessage){
		"missing":       func(v map[string]json.RawMessage) { delete(v, "policy.permissions") },
		"not a binding": func(v map[string]json.RawMessage) { v["policy.label"] = json.RawMessage(`"Administrator"`) },
		"must name":     func(v map[string]json.RawMessage) { v["--new-token-file"] = json.RawMessage(`42`) },
		"do not fit":    func(v map[string]json.RawMessage) { v["policy.permissions"] = json.RawMessage(`"read"`) },
	} {
		v := values()
		change(v)
		if err := bindFields(template, required, v, &store.AccountCommand{}); err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("%s: %v", name, err)
		}
	}
	crossing := []string{"account_id.inner"}
	if err := bindFields(store.AccountCommand{ID: "x"}, crossing, map[string]json.RawMessage{"account_id.inner": json.RawMessage(`1`)}, &store.AccountCommand{}); err == nil ||
		!strings.Contains(err.Error(), "crosses a value") {
		t.Errorf("a binding through a recorded value: %v", err)
	}
}

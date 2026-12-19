package main

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/ctlplne/freightctl/internal/store"
	"github.com/ctlplne/freightctl/internal/workflow"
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

// A restored connection or output policy stands in only for the exact
// source revision it came from and only for its own kind; anything else
// falls back to the bindings file's references, or stays unbound.
func TestEstateRebinderUsesOnlyExactRestoredRevisions(t *testing.T) {
	ref := func(c byte, v int) workflow.Reference {
		return workflow.Reference{ID: strings.Repeat(string(c), 8) + "-1111-4111-8111-111111111111", Version: v, Hash: strings.Repeat(string(c), 64)}
	}
	connection, output, key, restoredKeySource, intake := ref('a', 2), ref('b', 1), ref('c', 1), ref('e', 3), ref('f', 2)
	restoredConnection, restoredOutput, boundKey, restoredKey, restoredIntake := ref('1', 1), ref('2', 1), ref('3', 1), ref('4', 1), ref('5', 2)
	bind := estateRebinder(map[workflow.Reference]workflow.Reference{connection: restoredConnection}, map[workflow.Reference]workflow.Reference{output: restoredOutput},
		map[workflow.Reference]workflow.Reference{intake: restoredIntake}, map[workflow.Reference]workflow.Reference{restoredKeySource: restoredKey}, map[string]workflow.Reference{key.ID: boundKey})
	for name, c := range map[string]struct {
		kind   string
		source workflow.Reference
		want   workflow.Reference
		ok     bool
	}{
		"restored connection":            {"connection", connection, restoredConnection, true},
		"restored output policy":         {"processing_output_policy", output, restoredOutput, true},
		"bound key":                      {"public_encryption_key", key, boundKey, true},
		"restored key":                   {"public_encryption_key", restoredKeySource, restoredKey, true},
		"another revision of a key":      {"public_encryption_key", ref('e', 2), workflow.Reference{}, false},
		"key as a connection":            {"connection", restoredKeySource, workflow.Reference{}, false},
		"another revision of connection": {"connection", ref('a', 1), workflow.Reference{}, false},
		"output policy as a connection":  {"connection", output, workflow.Reference{}, false},
		"connection as an output policy": {"processing_output_policy", connection, workflow.Reference{}, false},
		"restored intake revision":       {"processing_output_policy", intake, restoredIntake, true},
		"another intake revision":        {"processing_output_policy", ref('f', 1), workflow.Reference{}, false},
		"intake policy as a connection":  {"connection", intake, workflow.Reference{}, false},
		"unknown":                        {"connection", ref('d', 1), workflow.Reference{}, false},
	} {
		if got, ok := bind(c.kind, c.source); ok != c.ok || got != c.want {
			t.Errorf("%s: %+v %v", name, got, ok)
		}
	}
}

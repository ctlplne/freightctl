package api

import (
	"bytes"
	"encoding/json"
	"os"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/ctlplne/freightctl/internal/store"
	"github.com/google/jsonschema-go/jsonschema"
)

const guestContractPath = "../../docs/api/guests.openapi.json"

// TestGuestContractMatchesTypesAndRoutes binds the guest-account contract
// to the routes the server registers and to the Go types on the wire. Set
// FREIGHTCTL_UPDATE_GUEST_CONTRACT=1 to regenerate its schemas after a type
// change, and review the diff.
func TestGuestContractMatchesTypesAndRoutes(t *testing.T) {
	raw, err := os.ReadFile(guestContractPath)
	if err != nil {
		t.Fatal(err)
	}
	var document map[string]any
	if json.Unmarshal(raw, &document) != nil {
		t.Fatal("guest contract unavailable")
	}
	var documented []string
	for path, methods := range document["paths"].(map[string]any) {
		for method := range methods.(map[string]any) {
			documented = append(documented, strings.ToUpper(method)+" "+path)
		}
	}
	registered := append(append([]string(nil), guestRoutes...), invitationRoutes...)
	sort.Strings(documented)
	sort.Strings(registered)
	if !reflect.DeepEqual(documented, registered) {
		t.Fatalf("documented %v, registered %v", documented, registered)
	}
	schemas := document["components"].(map[string]any)["schemas"].(map[string]any)
	update := os.Getenv("FREIGHTCTL_UPDATE_GUEST_CONTRACT") == "1"
	for name, build := range map[string]func() (*jsonschema.Schema, error){
		"GuestInput":            func() (*jsonschema.Schema, error) { return jsonschema.For[store.GuestInput](nil) },
		"GuestRecoverInput":     func() (*jsonschema.Schema, error) { return jsonschema.For[store.GuestRecoverInput](nil) },
		"Guest":                 func() (*jsonschema.Schema, error) { return jsonschema.For[store.Guest](nil) },
		"GuestIssue":            func() (*jsonschema.Schema, error) { return jsonschema.For[store.GuestIssue](nil) },
		"GuestResult":           func() (*jsonschema.Schema, error) { return jsonschema.For[store.GuestResult](nil) },
		"GuestOverview":         func() (*jsonschema.Schema, error) { return jsonschema.For[store.GuestOverview](nil) },
		"GuestDelegationInput":  func() (*jsonschema.Schema, error) { return jsonschema.For[store.GuestDelegationInput](nil) },
		"GuestDelegationResult": func() (*jsonschema.Schema, error) { return jsonschema.For[store.GuestDelegationResult](nil) },
		"GuestDelegationList":   func() (*jsonschema.Schema, error) { return jsonschema.For[guestDelegationList](nil) },
		"InvitationRequest":     func() (*jsonschema.Schema, error) { return jsonschema.For[invitationRequest](nil) },
		"GuestCredential":       func() (*jsonschema.Schema, error) { return jsonschema.For[GuestCredential](nil) },
	} {
		schema, err := build()
		if err != nil {
			t.Fatal(err)
		}
		wire, err := json.Marshal(schema)
		if err != nil {
			t.Fatal(err)
		}
		var expected any
		if json.Unmarshal(wire, &expected) != nil {
			t.Fatal(name)
		}
		if update {
			schemas[name] = expected
			continue
		}
		if !reflect.DeepEqual(schemas[name], expected) {
			t.Fatalf("%s drifted from its Go type", name)
		}
	}
	if update {
		if len(schemas) != 12 {
			t.Fatal("unexpected schema set", len(schemas))
		}
		var out bytes.Buffer
		encoder := json.NewEncoder(&out)
		encoder.SetEscapeHTML(false)
		encoder.SetIndent("", "  ")
		if err = encoder.Encode(document); err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(guestContractPath, out.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

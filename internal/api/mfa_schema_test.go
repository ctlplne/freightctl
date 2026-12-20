package api

import (
	"encoding/json"
	"os"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/ctlplne/freightctl/internal/store"
	"github.com/google/jsonschema-go/jsonschema"
)

// TestMFAContractMatchesTypesAndRoutes keeps docs/api/mfa.openapi.json bound
// to the routes the server registers (two-step sign-in and its passkeys) and
// the types it returns.
func TestMFAContractMatchesTypesAndRoutes(t *testing.T) {
	raw, err := os.ReadFile("../../docs/api/mfa.openapi.json")
	if err != nil {
		t.Fatal(err)
	}
	var document struct {
		Paths      map[string]map[string]json.RawMessage `json:"paths"`
		Components struct {
			Schemas map[string]json.RawMessage `json:"schemas"`
		} `json:"components"`
	}
	if json.Unmarshal(raw, &document) != nil {
		t.Fatal("MFA contract unavailable")
	}
	var documented []string
	for path, methods := range document.Paths {
		for method := range methods {
			documented = append(documented, strings.ToUpper(method)+" "+path)
		}
	}
	registered := append(append([]string(nil), mfaRoutes...), passkeyRoutes...)
	sort.Strings(documented)
	sort.Strings(registered)
	if !reflect.DeepEqual(documented, registered) {
		t.Fatalf("documented %v, registered %v", documented, registered)
	}
	for name, build := range map[string]func() (*jsonschema.Schema, error){
		"MFAStatus":      func() (*jsonschema.Schema, error) { return contractFor[store.MFAStatus](nil) },
		"MFAEnrollment":  func() (*jsonschema.Schema, error) { return contractFor[store.MFAEnrollment](nil) },
		"MFAResult":      func() (*jsonschema.Schema, error) { return contractFor[store.MFAResult](nil) },
		"MFACodeRequest": func() (*jsonschema.Schema, error) { return contractFor[mfaCodeRequest](nil) },
		"PasskeyList":    func() (*jsonschema.Schema, error) { return contractFor[passkeyList](nil) },
		"PasskeyCeremony": func() (*jsonschema.Schema, error) {
			return contractFor[store.PasskeyCeremony](nil)
		},
		"PasskeyResult": func() (*jsonschema.Schema, error) { return contractFor[store.PasskeyResult](nil) },
		"PasskeyRegistrationRequest": func() (*jsonschema.Schema, error) {
			return contractFor[passkeyRegistrationRequest](nil)
		},
	} {
		schema, err := build()
		if err != nil {
			t.Fatal(err)
		}
		wire, err := json.Marshal(schema)
		if err != nil {
			t.Fatal(err)
		}
		var expected, actual any
		if json.Unmarshal(wire, &expected) != nil || json.Unmarshal(document.Components.Schemas[name], &actual) != nil || !reflect.DeepEqual(actual, expected) {
			t.Fatalf("%s drifted from its Go type", name)
		}
	}
}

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

// TestShareContractMatchesTypesAndRoutes keeps docs/api/shares.openapi.json
// bound to the routes the server registers and the types it exchanges. Set
// FREIGHTCTL_UPDATE_SHARE_CONTRACT to a file path to write the schemas the
// Go types produce there instead of checking them; scripts/merge-contract-
// schemas.py puts them into the contract in its own order. Review the diff.
func TestShareContractMatchesTypesAndRoutes(t *testing.T) {
	raw, err := os.ReadFile("../../docs/api/shares.openapi.json")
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
		t.Fatal("share contract unavailable")
	}
	var documented []string
	for path, methods := range document.Paths {
		for method := range methods {
			documented = append(documented, strings.ToUpper(method)+" "+path)
		}
	}
	registered := append(append([]string(nil), shareRoutes...), sharedRoutes...)
	sort.Strings(documented)
	sort.Strings(registered)
	if !reflect.DeepEqual(documented, registered) {
		t.Fatalf("documented %v, registered %v", documented, registered)
	}
	out := os.Getenv("FREIGHTCTL_UPDATE_SHARE_CONTRACT")
	update, generated := out != "", map[string]any{}
	for name, build := range map[string]func() (*jsonschema.Schema, error){
		"ShareInput":            func() (*jsonschema.Schema, error) { return contractFor[store.ShareInput](nil) },
		"Share":                 func() (*jsonschema.Schema, error) { return contractFor[store.Share](nil) },
		"ShareIssue":            func() (*jsonschema.Schema, error) { return contractFor[store.ShareIssue](nil) },
		"ShareResult":           func() (*jsonschema.Schema, error) { return contractFor[store.ShareResult](nil) },
		"ShareList":             func() (*jsonschema.Schema, error) { return contractFor[shareList](nil) },
		"ShareAdmissionRequest": func() (*jsonschema.Schema, error) { return contractFor[shareAdmissionRequest](nil) },
		"ShareAdmission":        func() (*jsonschema.Schema, error) { return contractFor[ShareAdmission](nil) },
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
		if update {
			if json.Unmarshal(wire, &expected) != nil {
				t.Fatal(name)
			}
			generated[name] = expected
			continue
		}
		if json.Unmarshal(wire, &expected) != nil || json.Unmarshal(document.Components.Schemas[name], &actual) != nil || !reflect.DeepEqual(actual, expected) {
			t.Fatalf("%s drifted from its Go type", name)
		}
	}
	if update {
		var b bytes.Buffer
		encoder := json.NewEncoder(&b)
		encoder.SetEscapeHTML(false)
		if err = encoder.Encode(generated); err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(out, b.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

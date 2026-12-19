package api

import (
	"encoding/json"
	"os"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/google/jsonschema-go/jsonschema"
)

// TestRetentionContractMatchesTypesAndRoutes keeps the published contract
// bound to what the server actually registers and returns.
func TestRetentionContractMatchesTypesAndRoutes(t *testing.T) {
	raw, err := os.ReadFile("../../docs/api/retention.openapi.json")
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
		t.Fatal("retention contract unavailable")
	}
	var documented []string
	for path, methods := range document.Paths {
		for method := range methods {
			documented = append(documented, strings.ToUpper(method)+" "+path)
		}
	}
	registered := append([]string(nil), retentionRoutes...)
	sort.Strings(documented)
	sort.Strings(registered)
	if !reflect.DeepEqual(documented, registered) {
		t.Fatalf("documented %v, registered %v", documented, registered)
	}
	typed := map[string]func() (*jsonschema.Schema, error){
		"RetentionPolicy":        func() (*jsonschema.Schema, error) { return contractFor[store.RetentionPolicy](nil) },
		"RetentionPolicyCommand": func() (*jsonschema.Schema, error) { return contractFor[store.RetentionPolicyCommand](nil) },
		"FileRetention":          func() (*jsonschema.Schema, error) { return contractFor[store.FileRetention](nil) },
		"RetentionResult":        func() (*jsonschema.Schema, error) { return contractFor[store.RetentionResult](nil) },
		"LegalHoldRequest":       func() (*jsonschema.Schema, error) { return contractFor[legalHoldRequest](nil) },
		"FileDeletionRequest":    func() (*jsonschema.Schema, error) { return contractFor[fileDeletionRequest](nil) },
		"RetentionSweepRequest":  func() (*jsonschema.Schema, error) { return contractFor[retentionSweepRequest](nil) },
		"SweepResult":            func() (*jsonschema.Schema, error) { return contractFor[custody.SweepResult](nil) },
		"DeletionLedgerPage":     func() (*jsonschema.Schema, error) { return contractFor[store.DeletionLedgerPage](nil) },
		"DeletionLedgerReapplyRequest": func() (*jsonschema.Schema, error) {
			return contractFor[deletionLedgerReapplyRequest](nil)
		},
		"ReapplyResult": func() (*jsonschema.Schema, error) { return contractFor[custody.ReapplyResult](nil) },
	}
	for name, build := range typed {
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

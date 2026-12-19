package api

import (
	"bytes"
	"encoding/json"
	"os"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/ctlplne/freightctl/internal/checks"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/ctlplne/freightctl/internal/workflow"
	"github.com/google/jsonschema-go/jsonschema"
)

const checkContractPath = "../../docs/api/checks.openapi.json"

// TestCheckContractMatchesTypesAndRoutes binds the account notice
// contract to the registered routes and the Go types on the wire. Set FREIGHTCTL_UPDATE_CHECK_CONTRACT=1 to regenerate its
// schemas after a type change, and review the diff.
func TestCheckContractMatchesTypesAndRoutes(t *testing.T) {
	raw, err := os.ReadFile(checkContractPath)
	if err != nil {
		t.Fatal(err)
	}
	var document map[string]any
	if json.Unmarshal(raw, &document) != nil {
		t.Fatal("check contract unavailable")
	}
	var documented []string
	for path, methods := range document["paths"].(map[string]any) {
		for method := range methods.(map[string]any) {
			documented = append(documented, strings.ToUpper(method)+" "+path)
		}
	}
	registered := append([]string(nil), checkRoutes...)
	sort.Strings(documented)
	sort.Strings(registered)
	if !reflect.DeepEqual(documented, registered) {
		t.Fatalf("documented %v, registered %v", documented, registered)
	}
	schemas := document["components"].(map[string]any)["schemas"].(map[string]any)
	update := os.Getenv("FREIGHTCTL_UPDATE_CHECK_CONTRACT") == "1"
	for name, build := range map[string]func() (*jsonschema.Schema, error){
		"Configuration":         func() (*jsonschema.Schema, error) { return jsonschema.For[store.Configuration](nil) },
		"Decision":              func() (*jsonschema.Schema, error) { return jsonschema.For[workflow.Decision](nil) },
		"PGPKeyRequest":         func() (*jsonschema.Schema, error) { return jsonschema.For[checks.PGPKeyRequest](nil) },
		"PGPKeyView":            func() (*jsonschema.Schema, error) { return jsonschema.For[checks.PGPKeyView](nil) },
		"Page":                  func() (*jsonschema.Schema, error) { return jsonschema.For[checks.Page](nil) },
		"PolicyDecision":        func() (*jsonschema.Schema, error) { return jsonschema.For[checks.PolicyDecision](nil) },
		"PolicyRecheckDecision": func() (*jsonschema.Schema, error) { return jsonschema.For[checks.PolicyRecheckDecision](nil) },
		"PolicyRequest":         func() (*jsonschema.Schema, error) { return jsonschema.For[checks.PolicyRequest](nil) },
		"RecheckOptions":        func() (*jsonschema.Schema, error) { return jsonschema.For[checks.RecheckOptions](nil) },
		"RecheckPage":           func() (*jsonschema.Schema, error) { return jsonschema.For[checks.RecheckPage](nil) },
		"RecheckPreview":        func() (*jsonschema.Schema, error) { return jsonschema.For[checks.RecheckPreview](nil) },
		"RecheckProposal":       func() (*jsonschema.Schema, error) { return jsonschema.For[recheckProposal](nil) },
		"RecheckView":           func() (*jsonschema.Schema, error) { return jsonschema.For[checks.RecheckView](nil) },
		"RecoveryDecision":      func() (*jsonschema.Schema, error) { return jsonschema.For[checks.RecoveryDecision](nil) },
		"ReleaseDecision":       func() (*jsonschema.Schema, error) { return jsonschema.For[checks.ReleaseDecision](nil) },
		"Result":                func() (*jsonschema.Schema, error) { return jsonschema.For[checks.Result](nil) },
		"ScannerView":           func() (*jsonschema.Schema, error) { return jsonschema.For[checks.ScannerView](nil) },
		"View":                  func() (*jsonschema.Schema, error) { return jsonschema.For[checks.View](nil) },
	} {
		schema, err := build()
		if err != nil {
			t.Fatal(name, err)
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
		if len(schemas) != 19 {
			t.Fatal("unexpected schema set", len(schemas))
		}
		var out bytes.Buffer
		encoder := json.NewEncoder(&out)
		encoder.SetEscapeHTML(false)
		encoder.SetIndent("", "  ")
		if err = encoder.Encode(document); err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(checkContractPath, out.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

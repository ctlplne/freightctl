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

const packageContractPath = "../../docs/api/packages.openapi.json"

// TestPackageContractMatchesTypesAndRoutes binds the guest-package contract
// to the routes the server registers and to the Go types on the wire. Set
// FREIGHTCTL_UPDATE_PACKAGE_CONTRACT=1 to regenerate its schemas after a type
// change, and review the diff.
func TestPackageContractMatchesTypesAndRoutes(t *testing.T) {
	raw, err := os.ReadFile(packageContractPath)
	if err != nil {
		t.Fatal(err)
	}
	var document map[string]any
	if json.Unmarshal(raw, &document) != nil {
		t.Fatal("package contract unavailable")
	}
	var documented []string
	for path, methods := range document["paths"].(map[string]any) {
		for method := range methods.(map[string]any) {
			documented = append(documented, strings.ToUpper(method)+" "+path)
		}
	}
	registered := append(append([]string(nil), packageRoutes...), packagedRoutes...)
	sort.Strings(documented)
	sort.Strings(registered)
	if !reflect.DeepEqual(documented, registered) {
		t.Fatalf("documented %v, registered %v", documented, registered)
	}
	schemas := document["components"].(map[string]any)["schemas"].(map[string]any)
	update := os.Getenv("FREIGHTCTL_UPDATE_PACKAGE_CONTRACT") == "1"
	for name, build := range map[string]func() (*jsonschema.Schema, error){
		"PackageInput":            func() (*jsonschema.Schema, error) { return contractFor[store.PackageInput](nil) },
		"Package":                 func() (*jsonschema.Schema, error) { return contractFor[store.Package](nil) },
		"PackageIssue":            func() (*jsonschema.Schema, error) { return contractFor[store.PackageIssue](nil) },
		"PackageResult":           func() (*jsonschema.Schema, error) { return contractFor[store.PackageResult](nil) },
		"PackageList":             func() (*jsonschema.Schema, error) { return contractFor[packageList](nil) },
		"PackageDecision":         func() (*jsonschema.Schema, error) { return contractFor[store.PackageDecision](nil) },
		"PackageContentsRequest":  func() (*jsonschema.Schema, error) { return contractFor[packageContentsRequest](nil) },
		"PackageContents":         func() (*jsonschema.Schema, error) { return contractFor[store.PackageContents](nil) },
		"PackageRetrievalRequest": func() (*jsonschema.Schema, error) { return contractFor[packageRetrievalRequest](nil) },
		"PackageAdmission":        func() (*jsonschema.Schema, error) { return contractFor[PackageAdmission](nil) },
		"PackageApproverList":     func() (*jsonschema.Schema, error) { return contractFor[store.PackageApproverList](nil) },
		"PackageApprovalPolicy":   func() (*jsonschema.Schema, error) { return contractFor[store.PackageApprovalPolicy](nil) },
		"PackageApprovalPolicyInput": func() (*jsonschema.Schema, error) {
			return contractFor[store.PackageApprovalPolicyInput](nil)
		},
		"PackageApprovalPolicyResult": func() (*jsonschema.Schema, error) {
			return contractFor[store.PackageApprovalPolicyResult](nil)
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
		if len(schemas) != 15 {
			t.Fatal("unexpected schema set", len(schemas))
		}
		var out bytes.Buffer
		encoder := json.NewEncoder(&out)
		encoder.SetEscapeHTML(false)
		encoder.SetIndent("", "  ")
		if err = encoder.Encode(document); err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(packageContractPath, out.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

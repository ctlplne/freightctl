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

const brandingContractPath = "../../docs/api/branding.openapi.json"

// TestBrandingContractMatchesTypesAndRoutes binds the branding contract to
// the routes the server registers and to the Go types on the wire. Set
// FREIGHTCTL_UPDATE_BRANDING_CONTRACT=1 to regenerate its schemas after a
// type change, and review the diff.
func TestBrandingContractMatchesTypesAndRoutes(t *testing.T) {
	raw, err := os.ReadFile(brandingContractPath)
	if err != nil {
		t.Fatal(err)
	}
	var document map[string]any
	if json.Unmarshal(raw, &document) != nil {
		t.Fatal("branding contract unavailable")
	}
	var documented []string
	for path, methods := range document["paths"].(map[string]any) {
		for method := range methods.(map[string]any) {
			documented = append(documented, strings.ToUpper(method)+" "+path)
		}
	}
	registered := append(append([]string(nil), brandingRoutes...), brandingPublicRoutes...)
	sort.Strings(documented)
	sort.Strings(registered)
	if !reflect.DeepEqual(documented, registered) {
		t.Fatalf("documented %v, registered %v", documented, registered)
	}
	schemas := document["components"].(map[string]any)["schemas"].(map[string]any)
	update := os.Getenv("FREIGHTCTL_UPDATE_BRANDING_CONTRACT") == "1"
	for name, build := range map[string]func() (*jsonschema.Schema, error){
		"Branding":        func() (*jsonschema.Schema, error) { return jsonschema.For[store.Branding](nil) },
		"PublicBranding":  func() (*jsonschema.Schema, error) { return jsonschema.For[store.PublicBranding](nil) },
		"BrandingRequest": func() (*jsonschema.Schema, error) { return jsonschema.For[brandingRequest](nil) },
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
		if len(schemas) != 4 {
			t.Fatal("unexpected schema set", len(schemas))
		}
		var out bytes.Buffer
		encoder := json.NewEncoder(&out)
		encoder.SetEscapeHTML(false)
		encoder.SetIndent("", "  ")
		if err = encoder.Encode(document); err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(brandingContractPath, out.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

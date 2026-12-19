package api

import (
	"bytes"
	"encoding/json"
	"os"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/ctlplne/freightctl/internal/custody"
)

const namespaceRevisionContractPath = "../../docs/api/namespace-revisions.openapi.json"

// TestNamespaceRevisionContractMatchesTypesAndRoutes binds the revision
// history contract to its registered route and the Go type on the wire. Set
// FREIGHTCTL_UPDATE_NAMESPACE_REVISIONS_CONTRACT=1 to regenerate the schema
// after a type change, and review the diff.
func TestNamespaceRevisionContractMatchesTypesAndRoutes(t *testing.T) {
	raw, err := os.ReadFile(namespaceRevisionContractPath)
	if err != nil {
		t.Fatal(err)
	}
	var document map[string]any
	if json.Unmarshal(raw, &document) != nil {
		t.Fatal("revision history contract unavailable")
	}
	var documented []string
	for path, methods := range document["paths"].(map[string]any) {
		for method := range methods.(map[string]any) {
			documented = append(documented, strings.ToUpper(method)+" "+path)
		}
	}
	registered := append([]string(nil), namespaceRevisionRoutes...)
	sort.Strings(documented)
	sort.Strings(registered)
	if !reflect.DeepEqual(documented, registered) {
		t.Fatalf("documented %v, registered %v", documented, registered)
	}
	schemas := document["components"].(map[string]any)["schemas"].(map[string]any)
	schema, err := contractFor[custody.EntryRevisionHistory](nil)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := json.Marshal(schema)
	if err != nil {
		t.Fatal(err)
	}
	var expected any
	if json.Unmarshal(wire, &expected) != nil {
		t.Fatal("revision history schema")
	}
	if os.Getenv("FREIGHTCTL_UPDATE_NAMESPACE_REVISIONS_CONTRACT") == "1" {
		schemas["EntryRevisionHistory"] = expected
		var out bytes.Buffer
		encoder := json.NewEncoder(&out)
		encoder.SetEscapeHTML(false)
		encoder.SetIndent("", "  ")
		if err = encoder.Encode(document); err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(namespaceRevisionContractPath, out.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	if !reflect.DeepEqual(schemas["EntryRevisionHistory"], expected) {
		t.Fatal("EntryRevisionHistory drifted from its Go type")
	}
}

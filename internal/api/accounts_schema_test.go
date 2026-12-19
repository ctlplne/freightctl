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

const accountContractPath = "../../docs/api/accounts.openapi.json"

// TestAccountContractMatchesTypesAndRoutes binds the account notice
// contract to the registered routes and the Go types on the wire. Set FREIGHTCTL_UPDATE_ACCOUNT_CONTRACT=1 to regenerate its
// schemas after a type change, and review the diff.
func TestAccountContractMatchesTypesAndRoutes(t *testing.T) {
	raw, err := os.ReadFile(accountContractPath)
	if err != nil {
		t.Fatal(err)
	}
	var document map[string]any
	if json.Unmarshal(raw, &document) != nil {
		t.Fatal("account contract unavailable")
	}
	var documented []string
	for path, methods := range document["paths"].(map[string]any) {
		for method := range methods.(map[string]any) {
			documented = append(documented, strings.ToUpper(method)+" "+path)
		}
	}
	registered := append([]string(nil), accountRoutes...)
	sort.Strings(documented)
	sort.Strings(registered)
	if !reflect.DeepEqual(documented, registered) {
		t.Fatalf("documented %v, registered %v", documented, registered)
	}
	schemas := document["components"].(map[string]any)["schemas"].(map[string]any)
	update := os.Getenv("FREIGHTCTL_UPDATE_ACCOUNT_CONTRACT") == "1"
	for name, build := range map[string]func() (*jsonschema.Schema, error){
		"Account":        func() (*jsonschema.Schema, error) { return jsonschema.For[store.Account](nil) },
		"AccountCommand": func() (*jsonschema.Schema, error) { return jsonschema.For[store.AccountCommand](nil) },
		"AccountPage":    func() (*jsonschema.Schema, error) { return jsonschema.For[store.AccountPage](nil) },
		"AccountResult":  func() (*jsonschema.Schema, error) { return jsonschema.For[store.AccountResult](nil) },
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
		if len(schemas) != 5 {
			t.Fatal("unexpected schema set", len(schemas))
		}
		var out bytes.Buffer
		encoder := json.NewEncoder(&out)
		encoder.SetEscapeHTML(false)
		encoder.SetIndent("", "  ")
		if err = encoder.Encode(document); err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(accountContractPath, out.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

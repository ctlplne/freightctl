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

const accountTemplateContractPath = "../../docs/api/account-templates.openapi.json"

// TestAccountTemplateContractMatchesTypesAndRoutes binds the account template contract to
// the routes the server registers and to the Go types on the wire. Set
// FREIGHTCTL_UPDATE_ACCOUNT_TEMPLATE_CONTRACT=1 to regenerate its schemas after a
// type change, and review the diff.
func TestAccountTemplateContractMatchesTypesAndRoutes(t *testing.T) {
	raw, err := os.ReadFile(accountTemplateContractPath)
	if err != nil {
		t.Fatal(err)
	}
	var document map[string]any
	if json.Unmarshal(raw, &document) != nil {
		t.Fatal("account template contract unavailable")
	}
	var documented []string
	for path, methods := range document["paths"].(map[string]any) {
		for method := range methods.(map[string]any) {
			documented = append(documented, strings.ToUpper(method)+" "+path)
		}
	}
	registered := append([]string(nil), accountTemplateRoutes...)
	sort.Strings(documented)
	sort.Strings(registered)
	if !reflect.DeepEqual(documented, registered) {
		t.Fatalf("documented %v, registered %v", documented, registered)
	}
	schemas := document["components"].(map[string]any)["schemas"].(map[string]any)
	update := os.Getenv("FREIGHTCTL_UPDATE_ACCOUNT_TEMPLATE_CONTRACT") == "1"
	for name, build := range map[string]func() (*jsonschema.Schema, error){
		"AccountTemplateList":    func() (*jsonschema.Schema, error) { return jsonschema.For[accountTemplateList](nil) },
		"AccountTemplateCommand": func() (*jsonschema.Schema, error) { return jsonschema.For[store.AccountTemplateCommand](nil) },
		"AccountTemplateResult":  func() (*jsonschema.Schema, error) { return jsonschema.For[store.AccountTemplateResult](nil) },
		"TemplateAccountRequest": func() (*jsonschema.Schema, error) { return jsonschema.For[templateAccountRequest](nil) },
		"TemplateAccountResult":  func() (*jsonschema.Schema, error) { return jsonschema.For[store.TemplateAccountResult](nil) },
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
		if len(schemas) != 6 {
			t.Fatal("unexpected schema set", len(schemas))
		}
		var out bytes.Buffer
		encoder := json.NewEncoder(&out)
		encoder.SetEscapeHTML(false)
		encoder.SetIndent("", "  ")
		if err = encoder.Encode(document); err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(accountTemplateContractPath, out.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

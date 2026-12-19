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

const accountInactivityContractPath = "../../docs/api/account-inactivity.openapi.json"

// TestAccountInactivityContractMatchesTypesAndRoutes binds the account inactivity
// contract to the registered routes and the Go types on the wire. Set FREIGHTCTL_UPDATE_ACCOUNT_INACTIVITY_CONTRACT=1 to regenerate its
// schemas after a type change, and review the diff.
func TestAccountInactivityContractMatchesTypesAndRoutes(t *testing.T) {
	raw, err := os.ReadFile(accountInactivityContractPath)
	if err != nil {
		t.Fatal(err)
	}
	var document map[string]any
	if json.Unmarshal(raw, &document) != nil {
		t.Fatal("account inactivity contract unavailable")
	}
	var documented []string
	for path, methods := range document["paths"].(map[string]any) {
		for method := range methods.(map[string]any) {
			documented = append(documented, strings.ToUpper(method)+" "+path)
		}
	}
	registered := append([]string(nil), accountInactivityRoutes...)
	sort.Strings(documented)
	sort.Strings(registered)
	if !reflect.DeepEqual(documented, registered) {
		t.Fatalf("documented %v, registered %v", documented, registered)
	}
	schemas := document["components"].(map[string]any)["schemas"].(map[string]any)
	update := os.Getenv("FREIGHTCTL_UPDATE_ACCOUNT_INACTIVITY_CONTRACT") == "1"
	for name, build := range map[string]func() (*jsonschema.Schema, error){
		"AccountInactivityView":        func() (*jsonschema.Schema, error) { return contractFor[accountInactivityView](nil) },
		"AccountInactivityCommand":     func() (*jsonschema.Schema, error) { return contractFor[store.AccountInactivityCommand](nil) },
		"AccountInactivityResult":      func() (*jsonschema.Schema, error) { return contractFor[store.AccountInactivityResult](nil) },
		"AccountReactivationRequest":   func() (*jsonschema.Schema, error) { return contractFor[accountReactivationRequest](nil) },
		"AccountReactivation":          func() (*jsonschema.Schema, error) { return contractFor[store.AccountReactivation](nil) },
		"AccountGroupInactivityView":   func() (*jsonschema.Schema, error) { return contractFor[accountGroupInactivityView](nil) },
		"AccountGroupInactivityResult": func() (*jsonschema.Schema, error) { return contractFor[store.AccountGroupInactivityResult](nil) },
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
		if len(schemas) != 8 {
			t.Fatal("unexpected schema set", len(schemas))
		}
		var out bytes.Buffer
		encoder := json.NewEncoder(&out)
		encoder.SetEscapeHTML(false)
		encoder.SetIndent("", "  ")
		if err = encoder.Encode(document); err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(accountInactivityContractPath, out.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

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
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/ctlplne/freightctl/internal/workflow"
	"github.com/google/jsonschema-go/jsonschema"
)

const formContractPath = "../../docs/api/forms.openapi.json"

// TestFormContractMatchesTypesAndRoutes binds the secure-form contract
// to the routes the server registers and to the Go types on the wire. Set
// FREIGHTCTL_UPDATE_FORM_CONTRACT=1 to regenerate its schemas after a type
// change, and review the diff.
func TestFormContractMatchesTypesAndRoutes(t *testing.T) {
	raw, err := os.ReadFile(formContractPath)
	if err != nil {
		t.Fatal(err)
	}
	var document map[string]any
	if json.Unmarshal(raw, &document) != nil {
		t.Fatal("form contract unavailable")
	}
	var documented []string
	for path, methods := range document["paths"].(map[string]any) {
		for method := range methods.(map[string]any) {
			documented = append(documented, strings.ToUpper(method)+" "+path)
		}
	}
	registered := append(append([]string(nil), formRoutes...), formPublicRoutes...)
	sort.Strings(documented)
	sort.Strings(registered)
	if !reflect.DeepEqual(documented, registered) {
		t.Fatalf("documented %v, registered %v", documented, registered)
	}
	schemas := document["components"].(map[string]any)["schemas"].(map[string]any)
	update := os.Getenv("FREIGHTCTL_UPDATE_FORM_CONTRACT") == "1"
	for name, build := range map[string]func() (*jsonschema.Schema, error){
		"FormInput":            func() (*jsonschema.Schema, error) { return contractFor[store.FormInput](nil) },
		"Form":                 func() (*jsonschema.Schema, error) { return contractFor[store.Form](nil) },
		"FormIssue":            func() (*jsonschema.Schema, error) { return contractFor[store.FormIssue](nil) },
		"FormResult":           func() (*jsonschema.Schema, error) { return contractFor[store.FormResult](nil) },
		"FormList":             func() (*jsonschema.Schema, error) { return contractFor[formList](nil) },
		"FormSubmissionPage":   func() (*jsonschema.Schema, error) { return contractFor[FormSubmissionPage](nil) },
		"Submission":           func() (*jsonschema.Schema, error) { return contractFor[store.Submission](nil) },
		"PublicForm":           func() (*jsonschema.Schema, error) { return contractFor[store.PublicForm](nil) },
		"FormViewRequest":      func() (*jsonschema.Schema, error) { return contractFor[formViewRequest](nil) },
		"FormSubmitRequest":    func() (*jsonschema.Schema, error) { return contractFor[formSubmitRequest](nil) },
		"SubmissionReceipt":    func() (*jsonschema.Schema, error) { return contractFor[store.SubmissionReceipt](nil) },
		"SubmissionUpload":     func() (*jsonschema.Schema, error) { return contractFor[custody.SubmissionUpload](nil) },
		"FormSubmissionResult": func() (*jsonschema.Schema, error) { return contractFor[workflow.FormSubmissionResult](nil) },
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
		if len(schemas) != 14 {
			t.Fatal("unexpected schema set", len(schemas))
		}
		var out bytes.Buffer
		encoder := json.NewEncoder(&out)
		encoder.SetEscapeHTML(false)
		encoder.SetIndent("", "  ")
		if err = encoder.Encode(document); err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(formContractPath, out.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

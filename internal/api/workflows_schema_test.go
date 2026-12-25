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
	"github.com/ctlplne/freightctl/internal/workflow"
	"github.com/google/jsonschema-go/jsonschema"
)

const workflowContractPath = "../../docs/api/workflows.openapi.json"

// TestWorkflowContractMatchesTypesAndRoutes binds the account notice
// contract to the registered routes and the Go types on the wire. Set FREIGHTCTL_UPDATE_WORKFLOW_CONTRACT=1 to regenerate its
// schemas after a type change, and review the diff.
func TestWorkflowContractMatchesTypesAndRoutes(t *testing.T) {
	raw, err := os.ReadFile(workflowContractPath)
	if err != nil {
		t.Fatal(err)
	}
	var document map[string]any
	if json.Unmarshal(raw, &document) != nil {
		t.Fatal("workflow contract unavailable")
	}
	var documented []string
	for path, methods := range document["paths"].(map[string]any) {
		for method := range methods.(map[string]any) {
			documented = append(documented, strings.ToUpper(method)+" "+path)
		}
	}
	registered := append([]string(nil), workflowRoutes...)
	sort.Strings(documented)
	sort.Strings(registered)
	if !reflect.DeepEqual(documented, registered) {
		t.Fatalf("documented %v, registered %v", documented, registered)
	}
	schemas := document["components"].(map[string]any)["schemas"].(map[string]any)
	// workflow.Condition and workflow.ProgramNode contain themselves, which
	// the generator cannot follow: each stands for a hand-written schema
	// whose properties must be exactly the struct's JSON fields.
	recursive := map[string]reflect.Type{"Condition": reflect.TypeFor[workflow.Condition](), "ProgramNode": reflect.TypeFor[workflow.ProgramNode]()}
	conditionRef := deliveryEffect(&jsonschema.ForOptions{})
	for name, typ := range recursive {
		conditionRef.TypeSchemas[typ] = &jsonschema.Schema{Ref: "#/components/schemas/" + name}
		written, _ := schemas[name].(map[string]any)
		properties, _ := written["properties"].(map[string]any)
		var documented, fields []string
		for property := range properties {
			documented = append(documented, property)
		}
		for i := range typ.NumField() {
			field, _, _ := strings.Cut(typ.Field(i).Tag.Get("json"), ",")
			fields = append(fields, field)
		}
		sort.Strings(documented)
		sort.Strings(fields)
		if !reflect.DeepEqual(documented, fields) {
			t.Fatalf("the %s schema names %v, the Go type %v", name, documented, fields)
		}
	}
	update := os.Getenv("FREIGHTCTL_UPDATE_WORKFLOW_CONTRACT") == "1"
	for name, build := range map[string]func() (*jsonschema.Schema, error){
		"Configuration":   func() (*jsonschema.Schema, error) { return contractFor[store.Configuration](conditionRef) },
		"ConnectionView":  func() (*jsonschema.Schema, error) { return contractFor[workflow.ConnectionView](conditionRef) },
		"DeliveryEffect":  func() (*jsonschema.Schema, error) { return contractFor[store.OutboundDispatchEffect](nil) },
		"Decision":        func() (*jsonschema.Schema, error) { return contractFor[workflow.Decision](conditionRef) },
		"Difference":      func() (*jsonschema.Schema, error) { return contractFor[workflow.Difference](conditionRef) },
		"DraftRequest":    func() (*jsonschema.Schema, error) { return contractFor[workflow.DraftRequest](conditionRef) },
		"Preview":         func() (*jsonschema.Schema, error) { return contractFor[workflow.Preview](conditionRef) },
		"PreviewRequest":  func() (*jsonschema.Schema, error) { return contractFor[workflow.PreviewRequest](conditionRef) },
		"Result":          func() (*jsonschema.Schema, error) { return contractFor[workflow.Result](conditionRef) },
		"RunPage":         func() (*jsonschema.Schema, error) { return contractFor[workflow.RunPage](conditionRef) },
		"RunPreview":      func() (*jsonschema.Schema, error) { return contractFor[workflow.RunPreview](conditionRef) },
		"RunRequest":      func() (*jsonschema.Schema, error) { return contractFor[workflow.RunRequest](conditionRef) },
		"RunView":         func() (*jsonschema.Schema, error) { return contractFor[workflow.RunView](conditionRef) },
		"RunTimelineView": func() (*jsonschema.Schema, error) { return contractFor[workflow.RunTimelineView](conditionRef) },
		"WorkResult":      func() (*jsonschema.Schema, error) { return contractFor[workflow.WorkResult](conditionRef) },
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
		if err = os.WriteFile(workflowContractPath, out.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

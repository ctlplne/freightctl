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

const collectionContractPath = "../../docs/api/workflow-collections.openapi.json"

// TestCollectionContractMatchesTypesAndRoutes binds the account notice
// contract to the registered routes and the Go types on the wire. Set FREIGHTCTL_UPDATE_COLLECTION_CONTRACT=1 to regenerate its
// schemas after a type change, and review the diff.
func TestCollectionContractMatchesTypesAndRoutes(t *testing.T) {
	raw, err := os.ReadFile(collectionContractPath)
	if err != nil {
		t.Fatal(err)
	}
	var document map[string]any
	if json.Unmarshal(raw, &document) != nil {
		t.Fatal("collection contract unavailable")
	}
	var documented []string
	for path, methods := range document["paths"].(map[string]any) {
		for method := range methods.(map[string]any) {
			documented = append(documented, strings.ToUpper(method)+" "+path)
		}
	}
	var registered []string
	for _, c := range collectionRoutes {
		registered = append(registered, c.pattern)
	}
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
	update := os.Getenv("FREIGHTCTL_UPDATE_COLLECTION_CONTRACT") == "1"
	for name, build := range map[string]func() (*jsonschema.Schema, error){
		"CollectionConnectionPage": func() (*jsonschema.Schema, error) {
			return contractFor[workflow.CollectionConnectionPage](conditionRef)
		},
		"CollectionHandoffPage": func() (*jsonschema.Schema, error) { return contractFor[store.CollectionHandoffPage](conditionRef) },
		"CollectionHandoffPreview": func() (*jsonschema.Schema, error) {
			return contractFor[workflow.CollectionHandoffPreview](conditionRef)
		},
		"CollectionHandoffProposal": func() (*jsonschema.Schema, error) {
			return contractFor[workflow.CollectionHandoffProposal](conditionRef)
		},
		"CollectionHandoffSelection": func() (*jsonschema.Schema, error) {
			return contractFor[workflow.CollectionHandoffSelection](conditionRef)
		},
		"CollectionHandoffView": func() (*jsonschema.Schema, error) {
			return contractFor[workflow.CollectionHandoffView](conditionRef)
		},
		"CollectionPage":        func() (*jsonschema.Schema, error) { return contractFor[store.CollectionPage](conditionRef) },
		"CollectionPreview":     func() (*jsonschema.Schema, error) { return contractFor[workflow.CollectionPreview](conditionRef) },
		"CollectionRouting":     func() (*jsonschema.Schema, error) { return contractFor[store.CollectionRouting](conditionRef) },
		"CollectionRoutingPage": func() (*jsonschema.Schema, error) { return contractFor[store.CollectionRoutingPage](conditionRef) },
		"CollectionRoutingPreview": func() (*jsonschema.Schema, error) {
			return contractFor[workflow.CollectionRoutingPreview](conditionRef)
		},
		"CollectionRoutingProposal": func() (*jsonschema.Schema, error) {
			return contractFor[workflow.CollectionRoutingProposal](conditionRef)
		},
		"CollectionRoutingSelection": func() (*jsonschema.Schema, error) {
			return contractFor[workflow.CollectionRoutingSelection](conditionRef)
		},
		"CollectionRoutingView": func() (*jsonschema.Schema, error) {
			return contractFor[workflow.CollectionRoutingView](conditionRef)
		},
		"CollectionSelection": func() (*jsonschema.Schema, error) { return contractFor[workflow.CollectionSelection](conditionRef) },
		"CollectionStartRequest": func() (*jsonschema.Schema, error) {
			return contractFor[workflow.CollectionStartRequest](conditionRef)
		},
		"CollectionView": func() (*jsonschema.Schema, error) { return contractFor[workflow.CollectionView](conditionRef) },
		"CollectionWorkRequest": func() (*jsonschema.Schema, error) {
			return contractFor[workflow.CollectionWorkRequest](conditionRef)
		},
		"DeliveryEffect": func() (*jsonschema.Schema, error) { return contractFor[store.OutboundDispatchEffect](nil) },
		"Decision":       func() (*jsonschema.Schema, error) { return contractFor[workflow.Decision](conditionRef) },
		"Result":         func() (*jsonschema.Schema, error) { return contractFor[workflow.Result](conditionRef) },
		"RunPreview":     func() (*jsonschema.Schema, error) { return contractFor[workflow.RunPreview](conditionRef) },
		"SchedulableWorkflowPage": func() (*jsonschema.Schema, error) {
			return contractFor[workflow.SchedulableWorkflowPage](conditionRef)
		},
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
		if len(schemas) != 26 {
			t.Fatal("unexpected schema set", len(schemas))
		}
		var out bytes.Buffer
		encoder := json.NewEncoder(&out)
		encoder.SetEscapeHTML(false)
		encoder.SetIndent("", "  ")
		if err = encoder.Encode(document); err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(collectionContractPath, out.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

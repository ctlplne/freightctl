package api

import (
	"bytes"
	"encoding/json"
	"os"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/ctlplne/freightctl/internal/delivery"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/google/jsonschema-go/jsonschema"
)

const dispatchContractPath = "../../docs/api/outbound-dispatch.openapi.json"

// TestDispatchContractMatchesTypesAndRoutes binds the account notice
// contract to the registered routes and the Go types on the wire. Set FREIGHTCTL_UPDATE_DISPATCH_CONTRACT=1 to regenerate its
// schemas after a type change, and review the diff.
func TestDispatchContractMatchesTypesAndRoutes(t *testing.T) {
	raw, err := os.ReadFile(dispatchContractPath)
	if err != nil {
		t.Fatal(err)
	}
	var document map[string]any
	if json.Unmarshal(raw, &document) != nil {
		t.Fatal("dispatch contract unavailable")
	}
	var documented []string
	for path, methods := range document["paths"].(map[string]any) {
		for method := range methods.(map[string]any) {
			documented = append(documented, strings.ToUpper(method)+" "+path)
		}
	}
	var registered []string
	for _, c := range outboundDispatchRoutes {
		registered = append(registered, c.pattern)
	}
	sort.Strings(documented)
	sort.Strings(registered)
	if !reflect.DeepEqual(documented, registered) {
		t.Fatalf("documented %v, registered %v", documented, registered)
	}
	schemas := document["components"].(map[string]any)["schemas"].(map[string]any)
	// No dispatch type contains itself; conditionRef stays empty.
	conditionRef := &jsonschema.ForOptions{}
	update := os.Getenv("FREIGHTCTL_UPDATE_DISPATCH_CONTRACT") == "1"
	for name, build := range map[string]func() (*jsonschema.Schema, error){
		"DispatchAcknowledgements": func() (*jsonschema.Schema, error) { return jsonschema.For[dispatchAcknowledgements](conditionRef) },
		"DispatchDecision":         func() (*jsonschema.Schema, error) { return jsonschema.For[delivery.DispatchDecision](conditionRef) },
		"DispatchDeliveryView":     func() (*jsonschema.Schema, error) { return jsonschema.For[delivery.DispatchDeliveryView](conditionRef) },
		"DispatchPolicyChange":     func() (*jsonschema.Schema, error) { return jsonschema.For[delivery.DispatchPolicyChange](conditionRef) },
		"DispatchPreview":          func() (*jsonschema.Schema, error) { return jsonschema.For[delivery.DispatchPreview](conditionRef) },
		"DispatchProposal":         func() (*jsonschema.Schema, error) { return jsonschema.For[delivery.DispatchProposal](conditionRef) },
		"DispatchResult":           func() (*jsonschema.Schema, error) { return jsonschema.For[delivery.DispatchResult](conditionRef) },
		"DispatchSelection":        func() (*jsonschema.Schema, error) { return jsonschema.For[delivery.DispatchSelection](conditionRef) },
		"OutboundDispatchPage":     func() (*jsonschema.Schema, error) { return jsonschema.For[store.OutboundDispatchPage](conditionRef) },
		"OutboundDispatchPolicy":   func() (*jsonschema.Schema, error) { return jsonschema.For[store.OutboundDispatchPolicy](conditionRef) },
		"OutboundDispatchReview":   func() (*jsonschema.Schema, error) { return jsonschema.For[store.OutboundDispatchReview](conditionRef) },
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
		if len(schemas) != 12 {
			t.Fatal("unexpected schema set", len(schemas))
		}
		var out bytes.Buffer
		encoder := json.NewEncoder(&out)
		encoder.SetEscapeHTML(false)
		encoder.SetIndent("", "  ")
		if err = encoder.Encode(document); err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(dispatchContractPath, out.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

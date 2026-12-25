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

const scheduleContractPath = "../../docs/api/workflow-schedules.openapi.json"

// TestScheduleContractMatchesTypesAndRoutes binds the account notice
// contract to the registered routes and the Go types on the wire. Set FREIGHTCTL_UPDATE_SCHEDULE_CONTRACT=1 to regenerate its
// schemas after a type change, and review the diff.
func TestScheduleContractMatchesTypesAndRoutes(t *testing.T) {
	raw, err := os.ReadFile(scheduleContractPath)
	if err != nil {
		t.Fatal(err)
	}
	var document map[string]any
	if json.Unmarshal(raw, &document) != nil {
		t.Fatal("schedule contract unavailable")
	}
	var documented []string
	for path, methods := range document["paths"].(map[string]any) {
		for method := range methods.(map[string]any) {
			documented = append(documented, strings.ToUpper(method)+" "+path)
		}
	}
	var registered []string
	for _, c := range scheduleRoutes {
		registered = append(registered, c.pattern)
	}
	sort.Strings(documented)
	sort.Strings(registered)
	if !reflect.DeepEqual(documented, registered) {
		t.Fatalf("documented %v, registered %v", documented, registered)
	}
	schemas := document["components"].(map[string]any)["schemas"].(map[string]any)
	// No schedule type contains itself; conditionRef stays empty.
	conditionRef := deliveryEffect(&jsonschema.ForOptions{})
	update := os.Getenv("FREIGHTCTL_UPDATE_SCHEDULE_CONTRACT") == "1"
	for name, build := range map[string]func() (*jsonschema.Schema, error){
		"CollectionWorkRequest": func() (*jsonschema.Schema, error) {
			return contractFor[workflow.CollectionWorkRequest](conditionRef)
		},
		"DeliveryEffect": func() (*jsonschema.Schema, error) { return contractFor[store.OutboundDispatchEffect](nil) },
		"Decision":       func() (*jsonschema.Schema, error) { return contractFor[workflow.Decision](conditionRef) },
		"Result":         func() (*jsonschema.Schema, error) { return contractFor[workflow.Result](conditionRef) },
		"SchedulableWorkflowPage": func() (*jsonschema.Schema, error) {
			return contractFor[workflow.SchedulableWorkflowPage](conditionRef)
		},
		"ScheduleArrivalView":    func() (*jsonschema.Schema, error) { return contractFor[workflow.ScheduleArrivalView](conditionRef) },
		"ScheduleDraftRequest":   func() (*jsonschema.Schema, error) { return contractFor[workflow.ScheduleDraftRequest](conditionRef) },
		"ScheduleHistory":        func() (*jsonschema.Schema, error) { return contractFor[store.ScheduleHistory](conditionRef) },
		"ScheduleOccurrenceView": func() (*jsonschema.Schema, error) { return contractFor[store.ScheduleOccurrenceView](conditionRef) },
		"SchedulePage":           func() (*jsonschema.Schema, error) { return contractFor[store.SchedulePage](conditionRef) },
		"SchedulePreview":        func() (*jsonschema.Schema, error) { return contractFor[workflow.SchedulePreview](conditionRef) },
		"ScheduleSelection":      func() (*jsonschema.Schema, error) { return contractFor[workflow.ScheduleSelection](conditionRef) },
		"ScheduleTickRequest":    func() (*jsonschema.Schema, error) { return contractFor[workflow.ScheduleTickRequest](conditionRef) },
		"ScheduleView":           func() (*jsonschema.Schema, error) { return contractFor[workflow.ScheduleView](conditionRef) },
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
		if err = os.WriteFile(scheduleContractPath, out.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

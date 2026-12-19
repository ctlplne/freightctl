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

const onboardingPlanContractPath = "../../docs/api/onboarding-plans.openapi.json"

// TestOnboardingPlanContractMatchesTypesAndRoutes binds the account notice
// contract to the registered routes and the Go types on the wire. Set FREIGHTCTL_UPDATE_ONBOARDING_PLAN_CONTRACT=1 to regenerate its
// schemas after a type change, and review the diff.
func TestOnboardingPlanContractMatchesTypesAndRoutes(t *testing.T) {
	raw, err := os.ReadFile(onboardingPlanContractPath)
	if err != nil {
		t.Fatal(err)
	}
	var document map[string]any
	if json.Unmarshal(raw, &document) != nil {
		t.Fatal("onboarding plan contract unavailable")
	}
	var documented []string
	for path, methods := range document["paths"].(map[string]any) {
		for method := range methods.(map[string]any) {
			documented = append(documented, strings.ToUpper(method)+" "+path)
		}
	}
	registered := append([]string(nil), onboardingPlanRoutes...)
	sort.Strings(documented)
	sort.Strings(registered)
	if !reflect.DeepEqual(documented, registered) {
		t.Fatalf("documented %v, registered %v", documented, registered)
	}
	schemas := document["components"].(map[string]any)["schemas"].(map[string]any)
	update := os.Getenv("FREIGHTCTL_UPDATE_ONBOARDING_PLAN_CONTRACT") == "1"
	for name, build := range map[string]func() (*jsonschema.Schema, error){
		"OnboardingCommand":            func() (*jsonschema.Schema, error) { return jsonschema.For[store.OnboardingCommand](nil) },
		"OnboardingExchangeRequest":    func() (*jsonschema.Schema, error) { return jsonschema.For[workflow.OnboardingExchangeRequest](nil) },
		"OnboardingExchangeReview":     func() (*jsonschema.Schema, error) { return jsonschema.For[workflow.OnboardingExchangeReview](nil) },
		"OnboardingPage":               func() (*jsonschema.Schema, error) { return jsonschema.For[store.OnboardingPage](nil) },
		"OnboardingProbePage":          func() (*jsonschema.Schema, error) { return jsonschema.For[store.OnboardingProbePage](nil) },
		"OnboardingProbeRequest":       func() (*jsonschema.Schema, error) { return jsonschema.For[store.OnboardingProbeRequest](nil) },
		"OnboardingProbeView":          func() (*jsonschema.Schema, error) { return jsonschema.For[workflow.OnboardingProbeView](nil) },
		"OnboardingProbeWorkRequest":   func() (*jsonschema.Schema, error) { return jsonschema.For[workflow.OnboardingProbeWorkRequest](nil) },
		"OnboardingResult":             func() (*jsonschema.Schema, error) { return jsonschema.For[store.OnboardingResult](nil) },
		"OnboardingTestPage":           func() (*jsonschema.Schema, error) { return jsonschema.For[store.OnboardingTestPage](nil) },
		"OnboardingTestPreview":        func() (*jsonschema.Schema, error) { return jsonschema.For[workflow.OnboardingTestPreview](nil) },
		"OnboardingTestPreviewRequest": func() (*jsonschema.Schema, error) { return jsonschema.For[workflow.OnboardingTestPreviewRequest](nil) },
		"OnboardingTestStartRequest":   func() (*jsonschema.Schema, error) { return jsonschema.For[workflow.OnboardingTestStartRequest](nil) },
		"OnboardingTestView":           func() (*jsonschema.Schema, error) { return jsonschema.For[workflow.OnboardingTestView](nil) },
		"OnboardingView":               func() (*jsonschema.Schema, error) { return jsonschema.For[store.OnboardingView](nil) },
		"Result":                       func() (*jsonschema.Schema, error) { return jsonschema.For[workflow.Result](nil) },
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
		if len(schemas) != 17 {
			t.Fatal("unexpected schema set", len(schemas))
		}
		var out bytes.Buffer
		encoder := json.NewEncoder(&out)
		encoder.SetEscapeHTML(false)
		encoder.SetIndent("", "  ")
		if err = encoder.Encode(document); err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(onboardingPlanContractPath, out.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

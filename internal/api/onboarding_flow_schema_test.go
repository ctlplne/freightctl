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

const onboardingFlowContractPath = "../../docs/api/onboarding-flow.openapi.json"

// TestOnboardingFlowContractMatchesTypesAndRoutes binds the account notice
// contract to the registered routes and the Go types on the wire. Set FREIGHTCTL_UPDATE_ONBOARDING_FLOW_CONTRACT=1 to regenerate its
// schemas after a type change, and review the diff.
func TestOnboardingFlowContractMatchesTypesAndRoutes(t *testing.T) {
	raw, err := os.ReadFile(onboardingFlowContractPath)
	if err != nil {
		t.Fatal(err)
	}
	var document map[string]any
	if json.Unmarshal(raw, &document) != nil {
		t.Fatal("onboarding flow contract unavailable")
	}
	var documented []string
	for path, methods := range document["paths"].(map[string]any) {
		for method := range methods.(map[string]any) {
			documented = append(documented, strings.ToUpper(method)+" "+path)
		}
	}
	var registered []string
	for _, c := range onboardingFlowRoutes {
		registered = append(registered, c.pattern)
	}
	sort.Strings(documented)
	sort.Strings(registered)
	if !reflect.DeepEqual(documented, registered) {
		t.Fatalf("documented %v, registered %v", documented, registered)
	}
	schemas := document["components"].(map[string]any)["schemas"].(map[string]any)
	// No onboarding type contains itself; conditionRef stays empty.
	conditionRef := &jsonschema.ForOptions{}
	update := os.Getenv("FREIGHTCTL_UPDATE_ONBOARDING_FLOW_CONTRACT") == "1"
	for name, build := range map[string]func() (*jsonschema.Schema, error){
		"Decision":               func() (*jsonschema.Schema, error) { return jsonschema.For[workflow.Decision](conditionRef) },
		"OnboardingApprovalPage": func() (*jsonschema.Schema, error) { return jsonschema.For[store.OnboardingApprovalPage](conditionRef) },
		"OnboardingApprovalPolicy": func() (*jsonschema.Schema, error) {
			return jsonschema.For[store.OnboardingApprovalPolicy](conditionRef)
		},
		"OnboardingApprovalPolicyChange": func() (*jsonschema.Schema, error) {
			return jsonschema.For[workflow.OnboardingApprovalPolicyChange](conditionRef)
		},
		"OnboardingApprovalPreview": func() (*jsonschema.Schema, error) {
			return jsonschema.For[workflow.OnboardingApprovalPreview](conditionRef)
		},
		"OnboardingApprovalProposal": func() (*jsonschema.Schema, error) {
			return jsonschema.For[workflow.OnboardingApprovalProposal](conditionRef)
		},
		"OnboardingApprovalReview": func() (*jsonschema.Schema, error) {
			return jsonschema.For[store.OnboardingApprovalReview](conditionRef)
		},
		"OnboardingApprovalSelection": func() (*jsonschema.Schema, error) {
			return jsonschema.For[workflow.OnboardingApprovalSelection](conditionRef)
		},
		"OnboardingDispatchPage": func() (*jsonschema.Schema, error) { return jsonschema.For[store.OnboardingDispatchPage](conditionRef) },
		"OnboardingHandoffPage":  func() (*jsonschema.Schema, error) { return jsonschema.For[store.OnboardingHandoffPage](conditionRef) },
		"OnboardingHandoffPreview": func() (*jsonschema.Schema, error) {
			return jsonschema.For[workflow.OnboardingHandoffPreview](conditionRef)
		},
		"OnboardingHandoffProposal": func() (*jsonschema.Schema, error) {
			return jsonschema.For[workflow.OnboardingHandoffProposal](conditionRef)
		},
		"OnboardingHandoffSelection": func() (*jsonschema.Schema, error) {
			return jsonschema.For[workflow.OnboardingHandoffSelection](conditionRef)
		},
		"OnboardingHandoffView": func() (*jsonschema.Schema, error) {
			return jsonschema.For[workflow.OnboardingHandoffView](conditionRef)
		},
		"OnboardingObservationPage": func() (*jsonschema.Schema, error) {
			return jsonschema.For[store.OnboardingObservationPage](conditionRef)
		},
		"OnboardingObservationPreview": func() (*jsonschema.Schema, error) {
			return jsonschema.For[workflow.OnboardingObservationPreview](conditionRef)
		},
		"OnboardingObservationProposal": func() (*jsonschema.Schema, error) {
			return jsonschema.For[workflow.OnboardingObservationProposal](conditionRef)
		},
		"OnboardingObservationSelection": func() (*jsonschema.Schema, error) {
			return jsonschema.For[workflow.OnboardingObservationSelection](conditionRef)
		},
		"OnboardingObservationView": func() (*jsonschema.Schema, error) {
			return jsonschema.For[workflow.OnboardingObservationView](conditionRef)
		},
		"OnboardingProbeWorkRequest": func() (*jsonschema.Schema, error) {
			return jsonschema.For[workflow.OnboardingProbeWorkRequest](conditionRef)
		},
		"OnboardingProductionPreview": func() (*jsonschema.Schema, error) {
			return jsonschema.For[workflow.OnboardingProductionPreview](conditionRef)
		},
		"OnboardingProductionSelection": func() (*jsonschema.Schema, error) {
			return jsonschema.For[workflow.OnboardingProductionSelection](conditionRef)
		},
		"OnboardingProductionStart": func() (*jsonschema.Schema, error) {
			return jsonschema.For[workflow.OnboardingProductionStart](conditionRef)
		},
		"OnboardingProductionView": func() (*jsonschema.Schema, error) {
			return jsonschema.For[workflow.OnboardingProductionView](conditionRef)
		},
		"OnboardingReleasePage": func() (*jsonschema.Schema, error) { return jsonschema.For[store.OnboardingReleasePage](conditionRef) },
		"OnboardingReleasePreview": func() (*jsonschema.Schema, error) {
			return jsonschema.For[workflow.OnboardingReleasePreview](conditionRef)
		},
		"OnboardingReleaseProposal": func() (*jsonschema.Schema, error) {
			return jsonschema.For[workflow.OnboardingReleaseProposal](conditionRef)
		},
		"OnboardingReleaseSelection": func() (*jsonschema.Schema, error) {
			return jsonschema.For[workflow.OnboardingReleaseSelection](conditionRef)
		},
		"OnboardingReleaseView": func() (*jsonschema.Schema, error) {
			return jsonschema.For[workflow.OnboardingReleaseView](conditionRef)
		},
		"Result": func() (*jsonschema.Schema, error) { return jsonschema.For[workflow.Result](conditionRef) },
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
		if len(schemas) != 31 {
			t.Fatal("unexpected schema set", len(schemas))
		}
		var out bytes.Buffer
		encoder := json.NewEncoder(&out)
		encoder.SetEscapeHTML(false)
		encoder.SetIndent("", "  ")
		if err = encoder.Encode(document); err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(onboardingFlowContractPath, out.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

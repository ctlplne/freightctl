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

const agentContractPath = "../../docs/api/agents.openapi.json"

// TestAgentContractMatchesTypesAndRoutes binds the account notice
// contract to the registered routes and the Go types on the wire. Set FREIGHTCTL_UPDATE_AGENT_CONTRACT=1 to regenerate its
// schemas after a type change, and review the diff.
func TestAgentContractMatchesTypesAndRoutes(t *testing.T) {
	raw, err := os.ReadFile(agentContractPath)
	if err != nil {
		t.Fatal(err)
	}
	var document map[string]any
	if json.Unmarshal(raw, &document) != nil {
		t.Fatal("agent contract unavailable")
	}
	var documented []string
	for path, methods := range document["paths"].(map[string]any) {
		for method := range methods.(map[string]any) {
			documented = append(documented, strings.ToUpper(method)+" "+path)
		}
	}
	registered := append(append([]string(nil), agentRoutes...), agentEnrollRoutes...)
	sort.Strings(documented)
	sort.Strings(registered)
	if !reflect.DeepEqual(documented, registered) {
		t.Fatalf("documented %v, registered %v", documented, registered)
	}
	schemas := document["components"].(map[string]any)["schemas"].(map[string]any)
	update := os.Getenv("FREIGHTCTL_UPDATE_AGENT_CONTRACT") == "1"
	for name, build := range map[string]func() (*jsonschema.Schema, error){
		"AccountResult":           func() (*jsonschema.Schema, error) { return contractFor[store.AccountResult](nil) },
		"Agent":                   func() (*jsonschema.Schema, error) { return contractFor[store.Agent](nil) },
		"AgentClaimRequest":       func() (*jsonschema.Schema, error) { return contractFor[agentClaimRequest](nil) },
		"AgentEnrollmentRequest":  func() (*jsonschema.Schema, error) { return contractFor[store.AgentEnrollmentRequest](nil) },
		"AgentEnrollmentResult":   func() (*jsonschema.Schema, error) { return contractFor[store.AgentEnrollmentResult](nil) },
		"AgentJob":                func() (*jsonschema.Schema, error) { return contractFor[store.AgentJob](nil) },
		"AgentJobCommandResult":   func() (*jsonschema.Schema, error) { return contractFor[store.AgentJobCommandResult](nil) },
		"AgentJobLease":           func() (*jsonschema.Schema, error) { return contractFor[agentJobLease](nil) },
		"AgentJobPage":            func() (*jsonschema.Schema, error) { return contractFor[store.AgentJobPage](nil) },
		"AgentJobRenewRequest":    func() (*jsonschema.Schema, error) { return contractFor[agentJobRenewRequest](nil) },
		"AgentJobReport":          func() (*jsonschema.Schema, error) { return contractFor[store.AgentJobReport](nil) },
		"AgentJobRequest":         func() (*jsonschema.Schema, error) { return contractFor[store.AgentJobRequest](nil) },
		"AgentJobSchedule":        func() (*jsonschema.Schema, error) { return contractFor[store.AgentJobSchedule](nil) },
		"AgentJobSchedulePage":    func() (*jsonschema.Schema, error) { return contractFor[store.AgentJobSchedulePage](nil) },
		"AgentJobScheduleRequest": func() (*jsonschema.Schema, error) { return contractFor[store.AgentJobScheduleRequest](nil) },
		"AgentJobScheduleResult":  func() (*jsonschema.Schema, error) { return contractFor[store.AgentJobScheduleResult](nil) },
		"AgentPage":               func() (*jsonschema.Schema, error) { return contractFor[store.AgentPage](nil) },
		"AgentReport":             func() (*jsonschema.Schema, error) { return contractFor[store.AgentReport](nil) },
		"AgentRotateRequest":      func() (*jsonschema.Schema, error) { return contractFor[agentRotateRequest](nil) },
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
		if len(schemas) != 20 {
			t.Fatal("unexpected schema set", len(schemas))
		}
		var out bytes.Buffer
		encoder := json.NewEncoder(&out)
		encoder.SetEscapeHTML(false)
		encoder.SetIndent("", "  ")
		if err = encoder.Encode(document); err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(agentContractPath, out.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

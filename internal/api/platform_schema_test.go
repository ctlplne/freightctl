package api

import (
	"bytes"
	"encoding/json"
	"os"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/google/jsonschema-go/jsonschema"
)

const platformContractPath = "../../docs/api/platform.openapi.json"

// TestPlatformContractMatchesTypesAndRoutes binds the platform contract to
// platformRoutes (mapped to OpenAPI paths as the route index maps them: a
// pattern with no method is WebDAV's any-method route, listed as GET) and
// to the Go types of the liveness and readiness answers. Set
// FREIGHTCTL_UPDATE_PLATFORM_CONTRACT=1 to regenerate those schemas.
func TestPlatformContractMatchesTypesAndRoutes(t *testing.T) {
	raw, err := os.ReadFile(platformContractPath)
	if err != nil {
		t.Fatal(err)
	}
	var document map[string]any
	if json.Unmarshal(raw, &document) != nil {
		t.Fatal("platform contract unavailable")
	}
	var documented, registered []string
	for path, methods := range document["paths"].(map[string]any) {
		for method := range methods.(map[string]any) {
			documented = append(documented, strings.ToUpper(method)+" "+path)
		}
	}
	for _, route := range platformRoutes {
		method, pattern, ok := strings.Cut(route, " ")
		if !ok {
			method, pattern = "GET", route
		}
		registered = append(registered, method+" "+openAPIPath(pattern))
	}
	sort.Strings(documented)
	sort.Strings(registered)
	if !reflect.DeepEqual(documented, registered) {
		t.Fatalf("documented %v, registered %v", documented, registered)
	}
	schemas := document["components"].(map[string]any)["schemas"].(map[string]any)
	update := os.Getenv("FREIGHTCTL_UPDATE_PLATFORM_CONTRACT") == "1"
	for name, build := range map[string]func() (*jsonschema.Schema, error){
		"HealthAnswer":    func() (*jsonschema.Schema, error) { return jsonschema.For[healthAnswer](nil) },
		"ReadinessAnswer": func() (*jsonschema.Schema, error) { return jsonschema.For[readinessAnswer](nil) },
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
		if len(schemas) != 4 {
			t.Fatal("unexpected schema set", len(schemas))
		}
		var out bytes.Buffer
		encoder := json.NewEncoder(&out)
		encoder.SetEscapeHTML(false)
		encoder.SetIndent("", "  ")
		if err = encoder.Encode(document); err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(platformContractPath, out.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// TestLivenessAnswerIsAHealthAnswer: the liveness body is a fixed string;
// it must be exactly what its contract type encodes to.
func TestLivenessAnswerIsAHealthAnswer(t *testing.T) {
	want, err := json.Marshal(healthAnswer{Status: "process-running", TransferReadiness: "not-qualified"})
	if err != nil || string(want) != livenessBody {
		t.Fatalf("liveness body %s, contract type %s (%v)", livenessBody, want, err)
	}
}

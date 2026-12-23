package api

import (
	"bytes"
	"encoding/json"
	"os"
	"reflect"
	"sort"
	"strings"
	"testing"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/google/jsonschema-go/jsonschema"
)

const workspaceContractPath = "../../docs/api/partner-workspace.openapi.json"

// TestWorkspaceContractMatchesTypesAndRoutes binds the account notice
// contract to the registered routes and the Go types on the wire. Set FREIGHTCTL_UPDATE_WORKSPACE_CONTRACT=1 to regenerate its
// schemas after a type change, and review the diff.
func TestWorkspaceContractMatchesTypesAndRoutes(t *testing.T) {
	raw, err := os.ReadFile(workspaceContractPath)
	if err != nil {
		t.Fatal(err)
	}
	var document map[string]any
	if json.Unmarshal(raw, &document) != nil {
		t.Fatal("workspace contract unavailable")
	}
	var documented []string
	for path, methods := range document["paths"].(map[string]any) {
		for method := range methods.(map[string]any) {
			documented = append(documented, strings.ToUpper(method)+" "+path)
		}
	}
	registered := append([]string(nil), workspaceRoutes...)
	sort.Strings(documented)
	sort.Strings(registered)
	if !reflect.DeepEqual(documented, registered) {
		t.Fatalf("documented %v, registered %v", documented, registered)
	}
	schemas := document["components"].(map[string]any)["schemas"].(map[string]any)
	update := os.Getenv("FREIGHTCTL_UPDATE_WORKSPACE_CONTRACT") == "1"
	for name, build := range map[string]func() (*jsonschema.Schema, error){
		"AuditSegmentAnswer":    func() (*jsonschema.Schema, error) { return contractFor[auditSegmentAnswer](nil) },
		"AuditSegmentRequest":   func() (*jsonschema.Schema, error) { return contractFor[auditSegmentRequest](nil) },
		"EventPage":             func() (*jsonschema.Schema, error) { return contractFor[eventPage](nil) },
		"Identity":              func() (*jsonschema.Schema, error) { return contractFor[store.Identity](nil) },
		"PartnerCommand":        func() (*jsonschema.Schema, error) { return contractFor[store.PartnerCommand](nil) },
		"PartnerPage":           func() (*jsonschema.Schema, error) { return contractFor[store.PartnerPage](nil) },
		"PartnerResult":         func() (*jsonschema.Schema, error) { return contractFor[store.PartnerResult](nil) },
		"PartnerStorageCommand": func() (*jsonschema.Schema, error) { return contractFor[store.PartnerStorageCommand](nil) },
		"PartnerStorageLimit":   func() (*jsonschema.Schema, error) { return contractFor[store.PartnerStorageLimit](nil) },
		"PartnerStoragePage":    func() (*jsonschema.Schema, error) { return contractFor[custody.PartnerStoragePage](nil) },
		"Reconciliation":        func() (*jsonschema.Schema, error) { return contractFor[custody.Reconciliation](nil) },
		"SignedAudit":           func() (*jsonschema.Schema, error) { return contractFor[secure.SignedAudit](nil) },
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
		if len(schemas) != 13 {
			t.Fatal("unexpected schema set", len(schemas))
		}
		var out bytes.Buffer
		encoder := json.NewEncoder(&out)
		encoder.SetEscapeHTML(false)
		encoder.SetIndent("", "  ")
		if err = encoder.Encode(document); err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(workspaceContractPath, out.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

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
	"github.com/google/jsonschema-go/jsonschema"
)

const uploadContractPath = "../../docs/api/uploads.openapi.json"

// TestUploadContractMatchesTypesAndRoutes binds the account notice
// contract to the registered routes and the Go types on the wire. Set FREIGHTCTL_UPDATE_UPLOAD_CONTRACT=1 to regenerate its
// schemas after a type change, and review the diff.
func TestUploadContractMatchesTypesAndRoutes(t *testing.T) {
	raw, err := os.ReadFile(uploadContractPath)
	if err != nil {
		t.Fatal(err)
	}
	var document map[string]any
	if json.Unmarshal(raw, &document) != nil {
		t.Fatal("upload contract unavailable")
	}
	var documented []string
	for path, methods := range document["paths"].(map[string]any) {
		for method := range methods.(map[string]any) {
			documented = append(documented, strings.ToUpper(method)+" "+path)
		}
	}
	registered := append([]string(nil), uploadRoutes...)
	sort.Strings(documented)
	sort.Strings(registered)
	if !reflect.DeepEqual(documented, registered) {
		t.Fatalf("documented %v, registered %v", documented, registered)
	}
	schemas := document["components"].(map[string]any)["schemas"].(map[string]any)
	update := os.Getenv("FREIGHTCTL_UPDATE_UPLOAD_CONTRACT") == "1"
	for name, build := range map[string]func() (*jsonschema.Schema, error){
		"CreateUpload":     func() (*jsonschema.Schema, error) { return jsonschema.For[custody.CreateUpload](nil) },
		"FileUploadResult": func() (*jsonschema.Schema, error) { return jsonschema.For[fileUploadResult](nil) },
		"UploadPage":       func() (*jsonschema.Schema, error) { return jsonschema.For[custody.UploadPage](nil) },
		"UploadResult":     func() (*jsonschema.Schema, error) { return jsonschema.For[custody.UploadResult](nil) },
		"UploadView":       func() (*jsonschema.Schema, error) { return jsonschema.For[custody.UploadView](nil) },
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
		if len(schemas) != 6 {
			t.Fatal("unexpected schema set", len(schemas))
		}
		var out bytes.Buffer
		encoder := json.NewEncoder(&out)
		encoder.SetEscapeHTML(false)
		encoder.SetIndent("", "  ")
		if err = encoder.Encode(document); err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(uploadContractPath, out.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

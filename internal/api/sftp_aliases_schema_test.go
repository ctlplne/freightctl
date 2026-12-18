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

const sftpAliasContractPath = "../../docs/api/sftp-login-aliases.openapi.json"

// TestSFTPLoginAliasContractMatchesTypesAndRoutes binds the SFTP login name
// contract to the registered routes and the Go types on the wire. Set FREIGHTCTL_UPDATE_SFTP_ALIAS_CONTRACT=1 to regenerate its
// schemas after a type change, and review the diff.
func TestSFTPLoginAliasContractMatchesTypesAndRoutes(t *testing.T) {
	raw, err := os.ReadFile(sftpAliasContractPath)
	if err != nil {
		t.Fatal(err)
	}
	var document map[string]any
	if json.Unmarshal(raw, &document) != nil {
		t.Fatal("SFTP login name contract unavailable")
	}
	var documented []string
	for path, methods := range document["paths"].(map[string]any) {
		for method := range methods.(map[string]any) {
			documented = append(documented, strings.ToUpper(method)+" "+path)
		}
	}
	registered := append([]string(nil), sftpAliasRoutes...)
	sort.Strings(documented)
	sort.Strings(registered)
	if !reflect.DeepEqual(documented, registered) {
		t.Fatalf("documented %v, registered %v", documented, registered)
	}
	schemas := document["components"].(map[string]any)["schemas"].(map[string]any)
	update := os.Getenv("FREIGHTCTL_UPDATE_SFTP_ALIAS_CONTRACT") == "1"
	for name, build := range map[string]func() (*jsonschema.Schema, error){
		"SFTPLoginAliasPage":    func() (*jsonschema.Schema, error) { return jsonschema.For[store.SFTPLoginAliasPage](nil) },
		"SFTPLoginAliasRequest": func() (*jsonschema.Schema, error) { return jsonschema.For[sftpAliasRequest](nil) },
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
		if len(schemas) != 3 {
			t.Fatal("unexpected schema set", len(schemas))
		}
		var out bytes.Buffer
		encoder := json.NewEncoder(&out)
		encoder.SetEscapeHTML(false)
		encoder.SetIndent("", "  ")
		if err = encoder.Encode(document); err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(sftpAliasContractPath, out.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

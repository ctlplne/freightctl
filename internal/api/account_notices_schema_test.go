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

const accountNoticeContractPath = "../../docs/api/account-notices.openapi.json"

// TestAccountNoticeContractMatchesTypesAndRoutes binds the account notice
// contract to the registered routes and the Go types on the wire. Set FREIGHTCTL_UPDATE_ACCOUNT_NOTICE_CONTRACT=1 to regenerate its
// schemas after a type change, and review the diff.
func TestAccountNoticeContractMatchesTypesAndRoutes(t *testing.T) {
	raw, err := os.ReadFile(accountNoticeContractPath)
	if err != nil {
		t.Fatal(err)
	}
	var document map[string]any
	if json.Unmarshal(raw, &document) != nil {
		t.Fatal("account notice contract unavailable")
	}
	var documented []string
	for path, methods := range document["paths"].(map[string]any) {
		for method := range methods.(map[string]any) {
			documented = append(documented, strings.ToUpper(method)+" "+path)
		}
	}
	registered := append([]string(nil), accountNoticeRoutes...)
	sort.Strings(documented)
	sort.Strings(registered)
	if !reflect.DeepEqual(documented, registered) {
		t.Fatalf("documented %v, registered %v", documented, registered)
	}
	schemas := document["components"].(map[string]any)["schemas"].(map[string]any)
	update := os.Getenv("FREIGHTCTL_UPDATE_ACCOUNT_NOTICE_CONTRACT") == "1"
	for name, build := range map[string]func() (*jsonschema.Schema, error){
		"AccountNotice":                func() (*jsonschema.Schema, error) { return jsonschema.For[store.AccountNotice](nil) },
		"AccountNoticeRequest":         func() (*jsonschema.Schema, error) { return jsonschema.For[accountNoticeRequest](nil) },
		"AccountNoticeResult":          func() (*jsonschema.Schema, error) { return jsonschema.For[store.AccountNoticeResult](nil) },
		"AccountNoticeSettings":        func() (*jsonschema.Schema, error) { return jsonschema.For[store.AccountNoticeSettings](nil) },
		"AccountNoticeSettingsCommand": func() (*jsonschema.Schema, error) { return jsonschema.For[store.AccountNoticeSettingsCommand](nil) },
		"AccountNoticeSettingsResult":  func() (*jsonschema.Schema, error) { return jsonschema.For[store.AccountNoticeSettingsResult](nil) },
		"AccountStopNoticePage":        func() (*jsonschema.Schema, error) { return jsonschema.For[store.AccountStopNoticePage](nil) },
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
		if len(schemas) != 8 {
			t.Fatal("unexpected schema set", len(schemas))
		}
		var out bytes.Buffer
		encoder := json.NewEncoder(&out)
		encoder.SetEscapeHTML(false)
		encoder.SetIndent("", "  ")
		if err = encoder.Encode(document); err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(accountNoticeContractPath, out.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

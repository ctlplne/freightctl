package api

import (
	"encoding/json"
	"os"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/ctlplne/freightctl/internal/store"
	"github.com/google/jsonschema-go/jsonschema"
)

func notificationSchemas() map[string]func() (*jsonschema.Schema, error) {
	return map[string]func() (*jsonschema.Schema, error){
		"NotificationSubscription": func() (*jsonschema.Schema, error) { return jsonschema.For[store.NotificationSubscription](nil) },
		"NotificationStatus":       func() (*jsonschema.Schema, error) { return jsonschema.For[store.NotificationStatus](nil) },
		"NotificationRevokeResult": func() (*jsonschema.Schema, error) { return jsonschema.For[notificationRevokeResult](nil) },
		"NotificationList":         func() (*jsonschema.Schema, error) { return jsonschema.For[notificationList](nil) },
	}
}

// TestNotificationContractMatchesTypesAndRoutes keeps
// docs/api/notifications.openapi.json bound to the registered routes and
// the Go types the server returns. FREIGHTCTL_PRINT_NOTIFICATION_SCHEMAS=1
// prints the generated schemas for review.
func TestNotificationContractMatchesTypesAndRoutes(t *testing.T) {
	if os.Getenv("FREIGHTCTL_PRINT_NOTIFICATION_SCHEMAS") == "1" {
		out := map[string]any{}
		for name, build := range notificationSchemas() {
			schema, err := build()
			if err != nil {
				t.Fatal(err)
			}
			out[name] = schema
		}
		b, _ := json.MarshalIndent(out, "", "  ")
		os.WriteFile(os.Getenv("FREIGHTCTL_SCHEMA_OUT"), b, 0o600)
	}
	raw, err := os.ReadFile("../../docs/api/notifications.openapi.json")
	if err != nil {
		t.Fatal(err)
	}
	var document struct {
		Paths      map[string]map[string]json.RawMessage `json:"paths"`
		Components struct {
			Schemas map[string]json.RawMessage `json:"schemas"`
		} `json:"components"`
	}
	if json.Unmarshal(raw, &document) != nil {
		t.Fatal("notification contract unavailable")
	}
	var documented []string
	for path, methods := range document.Paths {
		for method := range methods {
			documented = append(documented, strings.ToUpper(method)+" "+path)
		}
	}
	registered := append([]string(nil), notificationRoutes...)
	sort.Strings(documented)
	sort.Strings(registered)
	if !reflect.DeepEqual(documented, registered) {
		t.Fatalf("documented %v, registered %v", documented, registered)
	}
	for name, build := range notificationSchemas() {
		schema, err := build()
		if err != nil {
			t.Fatal(err)
		}
		wire, err := json.Marshal(schema)
		if err != nil {
			t.Fatal(err)
		}
		var expected, actual any
		if json.Unmarshal(wire, &expected) != nil || json.Unmarshal(document.Components.Schemas[name], &actual) != nil || !reflect.DeepEqual(actual, expected) {
			t.Fatalf("%s drifted from its Go type", name)
		}
	}
}

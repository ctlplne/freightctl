package api

import (
	"encoding/json"
	"reflect"

	"github.com/ctlplne/freightctl/internal/store"
	"github.com/google/jsonschema-go/jsonschema"
)

// contractTypeSchemas fixes how the schema generator renders two types that
// the JSON encoder writes differently from their Go shape. json.RawMessage
// is a JSON value already encoded (an object, a string, anything), and a
// []byte is written as a base64 string, or null when nil. Left to itself the
// generator describes both as arrays of byte values, which no server answer
// ever contains, so a client generated from the contract would reject real
// answers.
func contractTypeSchemas() map[reflect.Type]*jsonschema.Schema {
	return map[reflect.Type]*jsonschema.Schema{
		reflect.TypeFor[json.RawMessage](): {Description: "Any JSON value, as the matching read returns it"},
		reflect.TypeFor[[]byte]():          {Types: []string{"null", "string"}, ContentEncoding: "base64"},
	}
}

// deliveryEffect lets a contract describe what a delivery does once, under this
// name, instead of in each place that shows it.
func deliveryEffect(opts *jsonschema.ForOptions) *jsonschema.ForOptions {
	if opts.TypeSchemas == nil {
		opts.TypeSchemas = map[reflect.Type]*jsonschema.Schema{}
	}
	opts.TypeSchemas[reflect.TypeFor[store.OutboundDispatchEffect]()] = &jsonschema.Schema{Ref: "#/components/schemas/DeliveryEffect"}
	return opts
}

// contractFor is jsonschema.For with contractTypeSchemas added to opts;
// every contract test generates its schemas through it.
func contractFor[T any](opts *jsonschema.ForOptions) (*jsonschema.Schema, error) {
	merged := &jsonschema.ForOptions{TypeSchemas: contractTypeSchemas()}
	if opts != nil {
		merged.IgnoreInvalidTypes = opts.IgnoreInvalidTypes
		for t, s := range opts.TypeSchemas {
			merged.TypeSchemas[t] = s
		}
	}
	schema, err := jsonschema.For[T](merged)
	if err == nil {
		optionalNames(schema)
	}
	return schema, err
}

// optionalNames repairs what the generator makes of a pointer to a type that has
// a name in the contract: "null, and that type", which no value can be. Such
// fields are left out when they are empty, so they are never null.
func optionalNames(s *jsonschema.Schema) {
	if s == nil {
		return
	}
	if s.Ref != "" {
		s.Type, s.Types = "", nil
	}
	for _, p := range s.Properties {
		optionalNames(p)
	}
	optionalNames(s.Items)
	optionalNames(s.AdditionalProperties)
}

package api

import (
	"encoding/json"
	"reflect"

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
	return jsonschema.For[T](merged)
}

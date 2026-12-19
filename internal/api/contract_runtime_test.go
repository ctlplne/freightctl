package api

import (
	"encoding/json"
	"mime"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/google/jsonschema-go/jsonschema"
)

// The published contracts are checked against the Go types by each
// family's contract test. This checks them against what the server really
// sends: every JSON answer the HTTPS integration suite receives through its
// shared request helpers must be allowed by the response schema its route's
// contract publishes for that status. Like a building inspector who tests
// the actual wiring, not just the drawings.

type contractOperation struct {
	file     string
	method   string
	anyVerb  bool
	path     *regexp.Regexp
	literals int
	op       map[string]any
	document map[string]any
}

var runtimeContracts struct {
	once       sync.Once
	operations []contractOperation
	err        error
	resolved   sync.Map // file|method|path|status -> *jsonschema.Resolved (nil: no JSON schema)
	answers    atomic.Int64
	covered    sync.Map // file|method|path|status -> true, once validated
	texts      sync.Map // file -> the contract's words, for refusal codes
	refusals   sync.Map // file|code -> true, once a documented code is seen
}

var contractParameter = regexp.MustCompile(`\{[^}]+\}`)

func loadRuntimeContracts() {
	files, err := filepath.Glob(filepath.Join("..", "..", "docs", "api", "*.openapi.json"))
	if err != nil || len(files) == 0 {
		runtimeContracts.err = err
		return
	}
	for _, file := range files {
		raw, err := os.ReadFile(file)
		var document map[string]any
		if err != nil || json.Unmarshal(raw, &document) != nil {
			runtimeContracts.err = err
			return
		}
		runtimeContracts.texts.Store(filepath.Base(file), contractWords(string(raw)))
		paths, _ := document["paths"].(map[string]any)
		for path, item := range paths {
			methods, _ := item.(map[string]any)
			for method, raw := range methods {
				op, ok := raw.(map[string]any)
				if !ok {
					continue
				}
				var pattern strings.Builder
				pattern.WriteString("^")
				last, literals := 0, 0
				for _, m := range contractParameter.FindAllStringIndex(path, -1) {
					pattern.WriteString(regexp.QuoteMeta(path[last:m[0]]))
					literals += m[0] - last
					if path[m[0]:m[1]] == "{path}" {
						pattern.WriteString(".+")
					} else {
						pattern.WriteString("[^/]+")
					}
					last = m[1]
				}
				pattern.WriteString(regexp.QuoteMeta(path[last:]))
				literals += len(path) - last
				pattern.WriteString("$")
				anyVerb, _ := op["x-freightctl-any-method"].(bool)
				runtimeContracts.operations = append(runtimeContracts.operations, contractOperation{file: filepath.Base(file), method: strings.ToUpper(method),
					anyVerb: anyVerb, path: regexp.MustCompile(pattern.String()), literals: literals, op: op, document: document})
			}
		}
	}
}

// contractDefKey names one contract's component schema inside a combined
// $defs, so schemas from several contract files never collide.
func contractDefKey(file, name string) string {
	return strings.NewReplacer(".", "_", "-", "_").Replace(file) + "__" + name
}

// rewriteContractRefs points component references, in this contract file
// or another one ("other.openapi.json#/components/schemas/X"), at the
// combined $defs, and records every other file it reaches.
func rewriteContractRefs(v any, file string, files map[string]bool) any {
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, value := range x {
			if ref, ok := value.(string); ok && k == "$ref" {
				target, name, found := strings.Cut(ref, "#/components/schemas/")
				if found {
					if target != "" {
						target = filepath.Base(target)
						files[target] = true
					} else {
						target = file
					}
					out[k] = "#/$defs/" + contractDefKey(target, name)
					continue
				}
			}
			out[k] = rewriteContractRefs(value, file, files)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, value := range x {
			out[i] = rewriteContractRefs(value, file, files)
		}
		return out
	}
	return v
}

// contractDefs gathers the component schemas of file and of every contract
// file its schemas reach, keyed by contractDefKey.
func contractDefs(file string) (map[string]any, error) {
	defs := map[string]any{}
	pending, done := map[string]bool{file: true}, map[string]bool{}
	for len(pending) > 0 {
		var next string
		for f := range pending {
			next = f
			break
		}
		delete(pending, next)
		done[next] = true
		raw, err := os.ReadFile(filepath.Join("..", "..", "docs", "api", next))
		var document map[string]any
		if err != nil || json.Unmarshal(raw, &document) != nil {
			return nil, err
		}
		components, _ := document["components"].(map[string]any)
		schemas, _ := components["schemas"].(map[string]any)
		reached := map[string]bool{}
		for name, schema := range schemas {
			defs[contractDefKey(next, name)] = rewriteContractRefs(schema, next, reached)
		}
		for f := range reached {
			if !done[f] {
				pending[f] = true
			}
		}
	}
	return defs, nil
}

// contractResponseSchema finds the JSON schema a contract publishes for
// this operation and status, following a $ref to a shared response.
func contractResponseSchema(c contractOperation, status int) (*jsonschema.Resolved, error) {
	key := c.file + "|" + c.method + "|" + c.path.String() + "|" + strconv.Itoa(status)
	if v, ok := runtimeContracts.resolved.Load(key); ok {
		resolved, _ := v.(*jsonschema.Resolved)
		return resolved, nil
	}
	responses, _ := c.op["responses"].(map[string]any)
	response, ok := responses[strconv.Itoa(status)].(map[string]any)
	if !ok {
		response, _ = responses["default"].(map[string]any)
	}
	if ref, ok := response["$ref"].(string); ok {
		name := strings.TrimPrefix(ref, "#/components/responses/")
		components, _ := c.document["components"].(map[string]any)
		shared, _ := components["responses"].(map[string]any)
		response, _ = shared[name].(map[string]any)
	}
	content, _ := response["content"].(map[string]any)
	media, _ := content["application/json"].(map[string]any)
	schema, ok := media["schema"].(map[string]any)
	if !ok {
		runtimeContracts.resolved.Store(key, (*jsonschema.Resolved)(nil))
		return nil, nil
	}
	root, _ := rewriteContractRefs(schema, c.file, map[string]bool{}).(map[string]any)
	defs, err := contractDefs(c.file)
	if err != nil {
		return nil, err
	}
	root["$defs"] = defs
	raw, err := json.Marshal(root)
	if err != nil {
		return nil, err
	}
	var s jsonschema.Schema
	if err = json.Unmarshal(raw, &s); err != nil {
		return nil, err
	}
	resolved, err := s.Resolve(nil)
	if err != nil {
		return nil, err
	}
	runtimeContracts.resolved.Store(key, resolved)
	return resolved, nil
}

// checkResponseContract fails the test when a JSON answer is not allowed by
// its route's published contract. Answers from routes no contract covers
// (a test's own stand-in servers) and non-JSON answers are not checked.
func checkResponseContract(t *testing.T, method, rawPath string, response *http.Response, body []byte) {
	t.Helper()
	runtimeContracts.once.Do(loadRuntimeContracts)
	if runtimeContracts.err != nil {
		t.Fatal("published contracts unreadable", runtimeContracts.err)
	}
	media, _, _ := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if media != "application/json" || len(body) == 0 {
		return
	}
	path, _, _ := strings.Cut(rawPath, "?")
	var best *contractOperation
	for i := range runtimeContracts.operations {
		c := &runtimeContracts.operations[i]
		if (c.method != method && !c.anyVerb) || !c.path.MatchString(path) {
			continue
		}
		if best == nil || c.literals > best.literals {
			best = c
		}
	}
	if best == nil {
		return
	}
	resolved, err := contractResponseSchema(*best, response.StatusCode)
	if err != nil {
		t.Fatalf("contract %s: %s %s response schema for %d does not resolve: %v", best.file, method, best.path, response.StatusCode, err)
	}
	if resolved == nil {
		t.Fatalf("contract %s publishes no JSON answer for %s %s status %d, but the server sent one", best.file, method, best.path, response.StatusCode)
	}
	var instance any
	if err = json.Unmarshal(body, &instance); err != nil {
		t.Fatalf("%s %s answered %d with malformed JSON", method, best.path, response.StatusCode)
	}
	if err = resolved.Validate(instance); err != nil {
		message := err.Error()
		if len(message) > 300 {
			message = message[:300]
		}
		t.Fatalf("%s %s answered %d with a body its contract %s does not allow: %s", method, best.path, response.StatusCode, best.file, message)
	}
	// Answers give instants in UTC ("Z"), as the browser labels them. A
	// numeric offset means a time was answered in the server's own zone,
	// which shows as the wrong hour wherever that zone is not UTC.
	// A refusal names a stable code that its route's contract documents
	// (GOAL §16: machine-readable errors a client can act on).
	if response.StatusCode >= 400 {
		if body, ok := instance.(map[string]any); ok {
			if code, ok := body["error"].(string); ok {
				if shared, _ := sharedRefusalCodes(); shared[code] || documentedRefusal(best.file, code) {
					runtimeContracts.refusals.Store(best.file+"|"+code, true)
				} else {
					t.Errorf("%s %s answered %d with refusal code %q, which its contract %s does not name", method, best.path, response.StatusCode, code, best.file)
				}
			}
		}
	}
	for _, where := range localTimes(instance, "", nil) {
		t.Errorf("%s %s answered %d with a time in the server's zone instead of UTC: %s", method, best.path, response.StatusCode, where)
	}
	runtimeContracts.answers.Add(1)
	runtimeContracts.covered.Store(best.file+"|"+best.method+"|"+best.path.String()+"|"+strconv.Itoa(response.StatusCode), true)
}

// documentedRefusal reports whether a contract names a refusal code as a
// whole word.
func documentedRefusal(file, code string) bool {
	words, ok := runtimeContracts.texts.Load(file)
	return ok && code != "" && words.(map[string]bool)[code]
}

// rfc3339Offset matches an RFC 3339 instant written with a numeric offset
// rather than Z.
var rfc3339Offset = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]+)?[+-][0-9]{2}:[0-9]{2}$`)

// localTimes lists the JSON paths of answered instants that carry an
// offset, each with its value.
func localTimes(value any, at string, found []string) []string {
	switch v := value.(type) {
	case string:
		if rfc3339Offset.MatchString(v) {
			found = append(found, at+" = "+strconv.Quote(v))
		}
	case []any:
		for i, item := range v {
			found = localTimes(item, at+"["+strconv.Itoa(i)+"]", found)
		}
	case map[string]any:
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			found = localTimes(v[k], at+"."+k, found)
		}
	}
	return found
}

// TestMain runs the package's tests; with FREIGHTCTL_CONTRACT_CHECK_REPORT
// naming a file, it then writes how many JSON answers the runtime contract
// check validated and over how many operation and status pairs.
func TestMain(m *testing.M) {
	code := m.Run()
	if report := os.Getenv("FREIGHTCTL_CONTRACT_CHECK_REPORT"); report != "" {
		pairs, operations := 0, map[string]bool{}
		runtimeContracts.covered.Range(func(key, _ any) bool {
			pairs++
			k := key.(string)
			operations[k[:strings.LastIndex(k, "|")]] = true
			return true
		})
		replayed := 0
		idempotentReplays.covered.Range(func(_, _ any) bool {
			replayed++
			return true
		})
		data, _ := json.Marshal(map[string]int{"answers": int(runtimeContracts.answers.Load()), "operation_status_pairs": pairs, "operations": len(operations),
			"replays": int(idempotentReplays.checked.Load()), "replayed_operations": replayed})
		_ = os.WriteFile(report, append(data, '\n'), 0o600)
	}
	os.Exit(code)
}

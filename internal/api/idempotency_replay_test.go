package api

import (
	"bytes"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

// Every command that changes something carries an Idempotency-Key: sending
// the same command again with the same key must give back the first
// answer, not do the work twice. Think of a cloakroom ticket: handing the
// same ticket in again returns the same coat, never a second one. The HTTPS
// suite's two shared request helpers check this for every command they
// send: after a successful answer they send the identical request once
// more and require the same status and the same body. The only field
// allowed to differ is a "replayed" flag, which must then say true.
var idempotentReplays struct {
	checked atomic.Int64
	covered sync.Map
}

// replayCommand sends a successful keyed command again and compares the
// answers. It changes nothing for the calling test when the command is
// idempotent, which is the property under test.
func replayCommand(t *testing.T, server *httptest.Server, method, path string, cookie *http.Cookie, headers map[string]string, body []byte, first *http.Response, firstBody []byte) {
	t.Helper()
	if method == http.MethodGet || method == http.MethodHead || method == http.MethodOptions || headers["Idempotency-Key"] == "" ||
		first.StatusCode < 200 || first.StatusCode > 299 {
		return
	}
	route := replayRoute(method, path)
	// Documented exceptions, each for a stated reason:
	//   - a one-time code (TOTP or recovery) is spent once (docs/mfa.md), so
	//     a sign-in or MFA confirmation that carried one asks for a new code,
	//     and a confirmation also ends the session it was sent from; a
	//     passkey's answer is bound to a single-use challenge in the same
	//     way, so a sign-in that carried one asks for a new answer;
	//   - the deletion ledger's key is a prefix for one key per file, and
	//     each run reports what it found (docs/retention.md).
	if headers["X-Freightctl-MFA-Code"] != "" || headers["X-Freightctl-MFA-Passkey"] != "" || strings.HasSuffix(route, "/mfa/confirmation$") || strings.HasSuffix(route, "/retention/deletion-ledger/reapply$") {
		return
	}
	r, err := http.NewRequest(method, server.URL+path, bytes.NewReader(body))
	if err != nil {
		t.Fatal("replay construction failed")
	}
	if cookie != nil {
		r.AddCookie(cookie)
	}
	for name, value := range headers {
		r.Header.Set(name, value)
	}
	response, err := server.Client().Do(r)
	if err != nil {
		t.Fatalf("replay of %s %s failed to arrive", method, replayRoute(method, path))
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, (2<<20)+1))
	response.Body.Close()
	if err != nil {
		t.Fatalf("replay of %s %s unreadable", method, replayRoute(method, path))
	}
	// WebDAV evaluates its conditional headers against the current state
	// before it recovers a command, so a retry after success answers 412
	// (or 405 for MKCOL); a lost WebDAV answer is recovered through the
	// read-only namespace receipt endpoint, or with 200 and no claim about
	// current state (docs/protocols/webdav-read-profile.md). Nothing else is
	// a correct WebDAV replay.
	if strings.Contains(route, "/dav/") {
		state := ""
		var answer map[string]any
		if json.Unmarshal(data, &answer) == nil {
			state, _ = answer["namespace_state"].(string)
		}
		if response.StatusCode != http.StatusPreconditionFailed && response.StatusCode != http.StatusMethodNotAllowed &&
			!(response.StatusCode == http.StatusOK && (state == "not-asserted-original-receipt" || saysReplayed(data))) {
			t.Errorf("replaying %s %s with the same Idempotency-Key answered %d (%s), which is not a WebDAV recovery", method, route, response.StatusCode, state)
			return
		}
		idempotentReplays.checked.Add(1)
		idempotentReplays.covered.Store(method+" "+route, true)
		return
	}
	// A create answers 201 the first time and 200 on a replay, since
	// nothing new was made: with "replayed": true (docs/postgresql-failover.md),
	// or, for an exact receipt such as an integrity report, the very same
	// bytes.
	if response.StatusCode != first.StatusCode && !(first.StatusCode == http.StatusCreated && response.StatusCode == http.StatusOK &&
		(saysReplayed(data) || bytes.Equal(firstBody, data))) {
		t.Errorf("replaying %s %s with the same Idempotency-Key answered %d, the first answer was %d", method, route, response.StatusCode, first.StatusCode)
		return
	}
	if where := replayDifference(first, firstBody, response, data); where != "" {
		t.Errorf("replaying %s %s with the same Idempotency-Key answered a different body: %s", method, route, where)
		return
	}
	idempotentReplays.checked.Add(1)
	idempotentReplays.covered.Store(method+" "+route, true)
}

// saysReplayed reports whether a JSON answer carries "replayed": true at
// any depth.
func saysReplayed(body []byte) bool {
	var value any
	if json.Unmarshal(body, &value) != nil {
		return false
	}
	var walk func(any) bool
	walk = func(v any) bool {
		switch x := v.(type) {
		case map[string]any:
			if replayed, ok := x["replayed"].(bool); ok && replayed {
				return true
			}
			for _, item := range x {
				if walk(item) {
					return true
				}
			}
		case []any:
			for _, item := range x {
				if walk(item) {
					return true
				}
			}
		}
		return false
	}
	return walk(value)
}

// replayRoute names the contract route a path belongs to, so reports group
// by operation rather than by IDs.
func replayRoute(method, path string) string {
	runtimeContracts.once.Do(loadRuntimeContracts)
	path, _, _ = strings.Cut(path, "?")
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
		return "(no contract)"
	}
	return best.path.String()
}

// oneTimeSecrets are answer fields that hold a secret stored only as its
// fingerprint, so a replay cannot show them again.
var oneTimeSecrets = map[string]bool{"link_secret": true, "passcode": true}

// replayDifference says where two answers differ, ignoring a "replayed"
// flag that the replay sets to true; "" means they are the same.
func replayDifference(first *http.Response, firstBody []byte, again *http.Response, againBody []byte) string {
	a, _, _ := mime.ParseMediaType(first.Header.Get("Content-Type"))
	b, _, _ := mime.ParseMediaType(again.Header.Get("Content-Type"))
	if a != b {
		return "content type " + a + " then " + b
	}
	if a != "application/json" {
		if !bytes.Equal(firstBody, againBody) {
			return "body bytes"
		}
		return ""
	}
	var x, y any
	if json.Unmarshal(firstBody, &x) != nil || json.Unmarshal(againBody, &y) != nil {
		return "malformed JSON"
	}
	return jsonDifference(x, y, "")
}

func jsonDifference(x, y any, at string) string {
	switch a := x.(type) {
	case map[string]any:
		b, ok := y.(map[string]any)
		if !ok {
			return at + " changed type"
		}
		keys := map[string]bool{}
		for k := range a {
			keys[k] = true
		}
		for k := range b {
			keys[k] = true
		}
		names := make([]string, 0, len(keys))
		for k := range keys {
			names = append(names, k)
		}
		sort.Strings(names)
		for _, k := range names {
			// A replay may mark itself replayed; a read that happens to be
			// a POST answers the same flag both times.
			if k == "replayed" && !reflect.DeepEqual(a[k], b[k]) {
				if again, ok := b[k].(bool); !ok || !again {
					return at + ".replayed is not true on the replay"
				}
				continue
			}
			left, inLeft := a[k]
			right, inRight := b[k]
			// A secret freightctl keeps only as a fingerprint is shown in the
			// first answer and never again (docs/shares.md).
			if inLeft && !inRight && oneTimeSecrets[k] {
				continue
			}
			if inLeft != inRight {
				return at + "." + k + " present only once"
			}
			if where := jsonDifference(left, right, at+"."+k); where != "" {
				return where
			}
		}
		return ""
	case []any:
		b, ok := y.([]any)
		if !ok || len(a) != len(b) {
			return at + " changed length"
		}
		for i := range a {
			if where := jsonDifference(a[i], b[i], at+"["+strconv.Itoa(i)+"]"); where != "" {
				return where
			}
		}
		return ""
	default:
		if !reflect.DeepEqual(x, y) {
			return at + " changed value"
		}
		return ""
	}
}

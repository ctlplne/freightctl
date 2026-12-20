//go:build integration

package api

import (
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
)

// TestEveryRouteRefusesStrangersOverHTTPS walks the server's own route
// ledger over real HTTPS on real PostgreSQL. Like trying every door in the
// building: with no key, with a real key in another tenant's or partner's
// lock, and with the master key but nothing in hand. No door may open for a
// stranger, and no command may run without its body and idempotency key.
func TestEveryRouteRefusesStrangersOverHTTPS(t *testing.T) {
	_, scope, admin, server := browserAPI(t, time.Minute, custody.ExchangeSettings{MaxLifetime: time.Hour, MaxSenders: 16, MaxOpenViews: 128, MaxEndpoints: 16})
	// The sign-in and logout routes check their own request shape first:
	// they are how a browser obtains or ends a session.
	preAuthentication := map[string]int{
		"POST /v1/tenants/{tenant}/partners/{partner}/browser-session": 400,
		"POST /v1/browser/logout":                                      400,
	}
	// A deployment-level setting the fixture leaves off, answered before
	// the credential is looked up. It names no tenant data.
	unconfigured := `{"error":"audit_signing_unconfigured"}`
	call := func(route, tenant, partner string, credential bool) (int, string) {
		t.Helper()
		method, pattern, ok := strings.Cut(route, " ")
		if !ok {
			method, pattern = "GET", route
		}
		path := strings.NewReplacer("{tenant}", tenant, "{partner}", partner, "{path...}", "report.csv", "{version}", "1").Replace(pattern)
		for strings.Contains(path, "{") {
			i, j := strings.Index(path, "{"), strings.Index(path, "}")
			path = path[:i] + secure.NewID() + path[j+1:]
		}
		body := "{}"
		if strings.HasSuffix(pattern, "/mcp") {
			body = `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"` + mcpProtocolVersion + `","io.modelcontextprotocol/clientCapabilities":{}}}}`
		}
		r, err := http.NewRequest(method, server.URL+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Accept", "application/json, text/event-stream")
		r.Header.Set("Tus-Resumable", "1.0.0")
		// Protocol routes check their own framing first; give them valid
		// framing so the credential check is what answers.
		if strings.HasSuffix(pattern, "/mcp") {
			r.Header.Set("MCP-Protocol-Version", mcpProtocolVersion)
			r.Header.Set("Mcp-Method", "tools/list")
		}
		if method == "PATCH" && strings.Contains(pattern, "/tus/") {
			r.Header.Set("Content-Type", "application/offset+octet-stream")
			r.Header.Set("Upload-Offset", "0")
		}
		if credential {
			r.Header.Set("Authorization", "Bearer "+string(admin.Bytes))
		}
		response, err := server.Client().Do(r)
		if err != nil {
			t.Fatal(route, err)
		}
		defer response.Body.Close()
		answer, _ := io.ReadAll(io.LimitReader(response.Body, 4096))
		return response.StatusCode, strings.TrimSpace(string(answer))
	}
	routes := servedRoutes(t)
	checked := 0
	for _, route := range routes {
		if _, public := publicRoutes[route]; public {
			continue
		}
		checked++
		status, body := call(route, scope.Tenant, scope.Partner, false)
		if want, ok := preAuthentication[route]; ok {
			if status != want {
				t.Errorf("%s anonymous: %d %s", route, status, body)
			}
		} else if status != 401 {
			t.Errorf("%s anonymous: %d %s, want 401", route, status, body)
		}
		for _, stranger := range [][2]string{{secure.NewID(), scope.Partner}, {scope.Tenant, secure.NewID()}} {
			status, body = call(route, stranger[0], stranger[1], true)
			if status < 400 || status >= 500 && body != unconfigured {
				t.Errorf("%s with a credential for another tenant or partner: %d %s", route, status, body)
			}
		}
		method, _, _ := strings.Cut(route, " ")
		status, body = call(route, scope.Tenant, scope.Partner, true)
		// MCP carries reads (tools/list) over POST; its commands go through
		// tools/call, which applies the same keys and checks as these routes.
		read := method == "GET" || method == "HEAD" || strings.HasSuffix(route, "/mcp")
		if status >= 500 && body != unconfigured || status < 300 && !read {
			t.Errorf("%s with an empty authorized request: %d %s", route, status, body)
		}
	}
	// The public routes stay public and hold nothing for strangers.
	for route := range publicRoutes {
		if status, body := call(route, scope.Tenant, scope.Partner, false); status >= 500 || strings.HasPrefix(route, "POST ") && status < 300 {
			t.Errorf("%s public: %d %s", route, status, body)
		}
	}
	// The list of ways in is the same for everyone: a stranger with no key
	// and the signed-in administrator read the same five flags and nothing
	// else, so the answer cannot reveal who anyone is.
	_, anonymous := call("GET /v1/sign-in/methods", scope.Tenant, scope.Partner, false)
	_, signedIn := call("GET /v1/sign-in/methods", scope.Tenant, scope.Partner, true)
	if anonymous != signedIn || anonymous != `{"oidc":false,"saml":false,"ldap":false,"radius":false,"passkeys":false}` {
		t.Errorf("sign-in methods differ by caller or name more than the five flags: %s | %s", anonymous, signedIn)
	}
	if checked < 250 {
		t.Fatalf("only %d protected routes walked", checked)
	}
}

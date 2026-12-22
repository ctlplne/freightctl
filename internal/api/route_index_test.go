package api

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/custody"
)

// The route index is the whole HTTPS surface in one OpenAPI document: every
// pattern the server registers, who may call it, and which detailed contract
// (if any) publishes its bodies. It is generated from the mux's own ledger,
// so it cannot drift: set FREIGHTCTL_UPDATE_ROUTE_INDEX=1 to rewrite it after
// a route change, and review the diff.
const routeIndexPath = "../../docs/api/openapi.json"

// Routes answered without any credential, and why.
var publicRoutes = map[string]string{
	"GET /{$}":                          "The browser workspace page. It holds no data; everything it shows comes from authenticated routes.",
	"GET /assets/":                      "Static, content-addressed browser assets.",
	"GET /healthz":                      "Process liveness only. It does not claim transfer readiness.",
	"GET /readyz":                       "Local dependency readiness (database, row security, storage). It names no tenant data.",
	"GET /metrics":                      "Prometheus text, only when the operator configured a metrics token; 404 otherwise.",
	"GET /v1/oidc/start":                "Directory sign-in start: redirects to the configured OIDC provider with a sealed attempt cookie; 404 when OIDC is not configured.",
	"POST /v1/ldap/sign-in":             "Directory password sign-in: same-origin only; the directory's bind of the person's entry is the authority; it sets a browser session for the delegated account; 404 when LDAP is not configured.",
	"POST /v1/radius/sign-in":           "RADIUS password sign-in over RadSec: same-origin only; the RADIUS server's Access-Accept is the authority, and an Access-Challenge returns a single-use challenge token instead of a session; 404 when RADIUS is not configured.",
	"POST /v1/radius/sign-in/challenge": "Answer to a RADIUS challenge such as a one-time code: same-origin only; the token is consumed; an Access-Accept sets a browser session for the delegated account; 404 when RADIUS is not configured.",
	"GET /v1/oidc/callback":             "Directory sign-in return: the sealed attempt cookie and the provider's signed ID token are the authority; it sets a browser session for the delegated account.",
	"POST /v1/oidc/token-exchange":      "Agent sign-in (RFC 8693 token exchange): an access token the configured identity provider signed for an approved client and this audience is the authority; it returns that agent's delegated account credential, expiring no later than the token; 404 when not configured.",
	"GET /v1/saml/start":                "SAML sign-in start: redirects to the configured identity provider with a deflated AuthnRequest and a sealed attempt cookie naming its ID; 404 when SAML is not configured.",
	"POST /v1/saml/acs":                 "SAML assertion consumer: the sealed attempt cookie and an assertion signed by the pinned IdP certificate, answering exactly that attempt, are the authority; it sets a browser session for the delegated account.",
	"GET /v1/saml/metadata":             "SAML service provider metadata (entity ID and assertion consumer URL) for the IdP administrator. It names no tenant data; 404 when SAML is not configured.",
	"GET /v1/sign-in/methods":           "The sign-in page's list of ways in: five yes/no flags (OIDC, SAML, LDAP, RADIUS, passkeys), the same for everyone. It names no tenant, partner, provider, address or account, and it grants nothing.",
	"GET /v1/shared/{tenant}/{partner}/{share}/retrievals/{retrieval}":                       "Share-link download. The link secret is the authority, never a session.",
	"POST /v1/shared/{tenant}/{partner}/{share}/retrievals":                                  "Share-link admission. The link secret and passcode in the body are the authority.",
	"POST /v1/shared/{tenant}/{partner}/packages/{package}/contents":                         "Guest-package contents. The link secret and passcode in the body are the authority; it lists this one package only.",
	"POST /v1/shared/{tenant}/{partner}/packages/{package}/retrievals":                       "Guest-package member admission. The link secret and passcode in the body are the authority.",
	"GET /v1/shared/{tenant}/{partner}/packages/{package}/retrievals/{retrieval}":            "Guest-package member download. The link secret is the authority, never a session.",
	"POST /v1/shared/{tenant}/{partner}/invitations/{invitation}/redeem":                     "Guest invitation redemption. The link secret and passcode in the body are the authority; it issues only this invitation's guest credential.",
	"POST /v1/shared/{tenant}/{partner}/agent-enrollments/{enrollment}/claim":                "Remote agent enrollment. The one-time code in the body is the authority; it creates only this enrollment's agent account, with the credential digest the agent made, under the issuing manager's still-current credential.",
	"POST /v1/shared/{tenant}/{partner}/forms/{form}/view":                                   "Secure form questions. The form link secret in the body is the authority; it shows only this form's questions and file limits.",
	"POST /v1/shared/{tenant}/{partner}/forms/{form}/submissions":                            "Secure form submission. The form link secret in the body is the authority; it records validated answers and one declared file.",
	"PUT /v1/shared/{tenant}/{partner}/forms/{form}/submissions/{submission}/file":           "Secure form file bytes. The form link secret header is the authority; it accepts only the exact declared bytes of this one submission.",
	"GET /v1/shared/{tenant}/{partner}/forms/{form}/submissions/{submission}/file":           "How far a secure form file has come. The form link secret header is the authority; it shows sizes and a byte count of this one submission, no content.",
	"PATCH /v1/shared/{tenant}/{partner}/forms/{form}/submissions/{submission}/file":         "One piece of a secure form file. The form link secret header is the authority; it can only extend this one submission's declared file.",
	"POST /v1/shared/{tenant}/{partner}/forms/{form}/submissions/{submission}/file/complete": "End of a secure form file sent in pieces. The form link secret header is the authority; it accepts only the exact declared bytes of this one submission.",
	"POST /v1/shared/{tenant}/{partner}/registration-forms/{form}/view":                      "Guest sign-up form. The form link secret in the body is the authority; it shows only this form's label, permissions, guest lifetime and closing time.",
	"POST /v1/shared/{tenant}/{partner}/registration-forms/{form}/requests":                  "Guest sign-up request. The form link secret in the body is the authority; it records one request for access, which grants nothing until the form's inviter approves.",
	"POST /v1/shared/{tenant}/{partner}/registration-requests/{request}/status":              "Guest sign-up status. The request's claim in the body is the authority; it shows only that request's decision and the invitation the claim opens.",
	"GET /v1/shared/{tenant}/{partner}/branding":                                             "Partner branding for link pages: the name, accent colour, welcome line and logo digest the partner chose to show anyone holding a link into it. It grants nothing.",
	"GET /v1/shared/{tenant}/{partner}/branding/logo":                                        "Partner logo for link pages: the stored, re-encoded PNG, served as an image with nosniff and a sandbox policy. It grants nothing.",
}

var httpMethods = map[string]bool{"get": true, "put": true, "post": true, "delete": true, "options": true, "head": true, "patch": true, "trace": true}

func servedRoutes(t *testing.T) []string {
	t.Helper()
	s, _ := newServer(&custody.Service{}, nil, Options{BrowserSessionLifetime: time.Minute})
	if s == nil || len(s.routes) == 0 {
		t.Fatal("no route ledger")
	}
	return s.routes
}

// openAPIPath turns a ServeMux pattern into an OpenAPI path template.
func openAPIPath(pattern string) string {
	switch pattern {
	case "/{$}":
		return "/"
	case "/assets/":
		return "/assets/{asset}"
	}
	return strings.ReplaceAll(pattern, "{path...}", "{path}")
}

func routeArea(path string) string {
	switch {
	case strings.HasPrefix(path, "/v1/shared/") && strings.Contains(path, "/packages/"):
		return "packages"
	case strings.HasPrefix(path, "/v1/shared/") && strings.Contains(path, "/forms/"):
		return "forms"
	case strings.HasPrefix(path, "/v1/shared/") && strings.Contains(path, "/agent-enrollments/"):
		return "agents"
	case strings.HasPrefix(path, "/v1/shared/") && strings.Contains(path, "/invitations/"):
		return "guests"
	case strings.HasPrefix(path, "/v1/shared/") && (strings.Contains(path, "/registration-forms/") || strings.Contains(path, "/registration-requests/")):
		return "guest-registrations"
	case strings.Contains(path, "/partners/{partner}/guest-registration"):
		return "guest-registrations"
	case strings.HasPrefix(path, "/v1/shared/") && strings.Contains(path, "/branding"):
		return "branding"
	case strings.Contains(path, "/partners/{partner}/guest-delegations"):
		return "guests"
	case strings.HasPrefix(path, "/v1/shared/"):
		return "shares"
	case strings.HasPrefix(path, "/v1/browser/"):
		return "browser-session"
	case strings.HasPrefix(path, "/v1/oidc/"):
		return "oidc-sign-in"
	case strings.HasPrefix(path, "/v1/ldap/"):
		return "ldap-sign-in"
	case strings.HasPrefix(path, "/v1/radius/"):
		return "radius-sign-in"
	case strings.HasPrefix(path, "/v1/saml/"):
		return "saml-sign-in"
	case strings.HasPrefix(path, "/v1/sign-in/"):
		return "sign-in"
	case !strings.HasPrefix(path, "/v1/"):
		return "service"
	}
	rest := path
	if _, after, ok := strings.Cut(path, "/partners/{partner}/"); ok {
		rest = after
	}
	area, _, _ := strings.Cut(rest, "/")
	return area
}

func operationID(method, path string) string {
	var b strings.Builder
	b.WriteString(strings.ToLower(method))
	for _, part := range strings.FieldsFunc(path, func(r rune) bool { return r == '/' || r == '-' || r == '{' || r == '}' || r == '.' || r == '$' }) {
		if part == "v1" || part == "tenants" || part == "partners" || part == "tenant" || part == "partner" {
			continue
		}
		b.WriteString(strings.ToUpper(part[:1]) + part[1:])
	}
	return b.String()
}

func buildRouteIndex(t *testing.T, routes []string) []byte {
	t.Helper()
	// Which detailed contract publishes each route's bodies.
	contracts := map[string][]string{}
	files, err := filepath.Glob("../../docs/api/*.openapi.json")
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range files {
		var d struct {
			Paths map[string]map[string]json.RawMessage `json:"paths"`
		}
		raw, err := os.ReadFile(file)
		if err != nil || json.Unmarshal(raw, &d) != nil {
			t.Fatal("unreadable contract", file)
		}
		for path, methods := range d.Paths {
			for method := range methods {
				if !httpMethods[method] {
					continue
				}
				key := strings.ToUpper(method) + " " + path
				contracts[key] = append(contracts[key], filepath.Base(file))
			}
		}
	}
	paths := map[string]map[string]any{}
	documented := 0
	for _, route := range routes {
		method, pattern, ok := strings.Cut(route, " ")
		anyMethod := !ok
		if anyMethod {
			method, pattern = "GET", route
		}
		path := openAPIPath(pattern)
		// Every route belongs to a named area; an empty one means a new
		// top-level path that routeArea does not know yet.
		area := routeArea(path)
		if area == "" {
			t.Fatalf("%s has no route area: name it in routeArea", route)
		}
		op := map[string]any{
			"operationId":          operationID(method, path),
			"tags":                 []string{area},
			"x-freightctl-pattern": route,
			"responses": map[string]any{"default": map[string]any{
				"description": "JSON. Refusals are {\"error\":\"code\"}; the code names the next step.",
			}},
		}
		var params []any
		for _, name := range strings.FieldsFunc(path, func(r rune) bool { return r == '/' }) {
			if strings.HasPrefix(name, "{") {
				params = append(params, map[string]any{"name": strings.Trim(name, "{}"), "in": "path", "required": true, "schema": map[string]any{"type": "string"}})
			}
		}
		if params != nil {
			op["parameters"] = params
		}
		switch reason, public := publicRoutes[route]; {
		case public:
			op["security"] = []any{}
			op["description"] = reason
		case route == "GET /v1/browser/session" || route == "POST /v1/browser/logout":
			op["security"] = []any{map[string]any{"browserSession": []any{}}}
		case strings.HasSuffix(route, "/browser-session"):
			op["security"] = []any{map[string]any{"credential": []any{}}}
			op["description"] = "Exchanges the account credential for a short-lived browser session cookie."
		default:
			op["security"] = []any{map[string]any{"credential": []any{}}, map[string]any{"browserSession": []any{}}}
		}
		if route == "GET /metrics" {
			op["security"] = []any{map[string]any{"metricsToken": []any{}}}
		}
		if anyMethod {
			// prepareDAVRequest refuses a request without Authorization
			// before any cookie is considered.
			op["security"] = []any{map[string]any{"credential": []any{}}}
			op["x-freightctl-any-method"] = true
			op["description"] = "WebDAV view of the same custody paths: reads and governed writes (PUT, DELETE, MKCOL, MOVE, COPY, PROPPATCH) under the same authority and conditions as the namespace routes. Bearer credential only; a browser cookie is not accepted. The pattern takes any method; it is listed once, as GET."
		}
		// An any-method route (WebDAV) is documented as GET with
		// x-freightctl-any-method; its contract links like any other.
		if c := contracts[strings.ToUpper(method)+" "+path]; len(c) > 0 {
			sort.Strings(c)
			op["x-freightctl-contract"] = c
			documented++
		} else {
			op["x-freightctl-contract"] = nil
		}
		if paths[path] == nil {
			paths[path] = map[string]any{}
		}
		key := strings.ToLower(method)
		if paths[path][key] != nil {
			t.Fatalf("two registrations for %s %s", method, path)
		}
		paths[path][key] = op
	}
	document := map[string]any{
		"openapi": "3.1.0",
		"info": map[string]any{
			"title":   "freightctl HTTPS route index",
			"version": "route-ledger-v1",
			"description": "Every route the freightctl server registers, generated from the server's own route ledger and checked by TestRouteIndexMatchesServedRoutes. " +
				"Detailed request and response schemas live in the contracts named by x-freightctl-contract; a null there means the bodies are not yet published as a schema. " +
				"TestEveryRouteRefusesStrangersOverHTTPS proves on real PostgreSQL that every non-public route refuses anonymous and wrong-tenant callers.",
		},
		"servers":                    []any{map[string]any{"url": "https://{host}", "variables": map[string]any{"host": map[string]any{"default": "127.0.0.1:8443"}}}},
		"x-freightctl-route-count":   len(routes),
		"x-freightctl-schema-routes": documented,
		"components": map[string]any{"securitySchemes": map[string]any{
			"credential":     map[string]any{"type": "http", "scheme": "bearer", "description": "The 64-hex-digit account credential. When present it always wins; a browser cookie is never used instead."},
			"browserSession": map[string]any{"type": "apiKey", "in": "cookie", "name": browserCookieName, "description": "Short-lived browser session for its own tenant and partner only. Every method other than GET and HEAD also needs the X-CSRF-Token header and a same-origin request."},
			"metricsToken":   map[string]any{"type": "http", "scheme": "bearer", "description": "The operator's metrics token, compared by digest."},
		}},
		"paths": paths,
	}
	var out bytes.Buffer
	encoder := json.NewEncoder(&out)
	encoder.SetEscapeHTML(false)
	encoder.SetIndent("", "  ")
	if err = encoder.Encode(document); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func TestRouteIndexMatchesServedRoutes(t *testing.T) {
	routes := servedRoutes(t)
	seen := map[string]bool{}
	for _, r := range routes {
		if seen[r] {
			t.Fatal("registered twice:", r)
		}
		seen[r] = true
	}
	for r := range publicRoutes {
		if !seen[r] {
			t.Fatal("a public route is not served:", r)
		}
	}
	want := buildRouteIndex(t, routes)
	if os.Getenv("FREIGHTCTL_UPDATE_ROUTE_INDEX") == "1" {
		if err := os.WriteFile(routeIndexPath, want, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	got, err := os.ReadFile(routeIndexPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatal("docs/api/openapi.json does not match the served routes; regenerate with FREIGHTCTL_UPDATE_ROUTE_INDEX=1 and review the diff")
	}
	// Every detailed contract describes only routes that exist.
	var index struct {
		Paths map[string]map[string]struct {
			Pattern string `json:"x-freightctl-pattern"`
		} `json:"paths"`
	}
	if json.Unmarshal(got, &index) != nil {
		t.Fatal("route index unreadable")
	}
	count := 0
	for path, methods := range index.Paths {
		for method, op := range methods {
			count++
			if !seen[op.Pattern] {
				t.Fatalf("%s %s names unserved pattern %q", method, path, op.Pattern)
			}
		}
	}
	if count != len(routes) {
		t.Fatalf("index has %d operations, server has %d routes", count, len(routes))
	}
	files, _ := filepath.Glob("../../docs/api/*.openapi.json")
	for _, file := range files {
		if filepath.Base(file) == "openapi.json" {
			continue
		}
		raw, _ := os.ReadFile(file)
		var d struct {
			Paths map[string]map[string]json.RawMessage `json:"paths"`
		}
		if json.Unmarshal(raw, &d) != nil {
			t.Fatal("unreadable contract", file)
		}
		for path, methods := range d.Paths {
			for method := range methods {
				if httpMethods[method] && index.Paths[path][method].Pattern == "" {
					t.Fatalf("%s documents %s %s, which the server does not serve", filepath.Base(file), method, path)
				}
			}
		}
	}
}

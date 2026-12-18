package oidc

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/delegation"
	"github.com/ctlplne/freightctl/internal/store"
)

const goodExchangeConfig = `{"schema_version":1,"tenant":"11111111-1111-4111-8111-111111111111","partner":"22222222-2222-4222-8222-222222222222",
"issuer":"https://idp.example.test/realms/freightctl","token_profile":"keycloak","audience":"freightctl","required_scope":"freightctl-exchange",
"manager_token_reference":"/s/m",
"agents":[{"client_id":"agent-orders","permissions":["write","read","list"],"namespace_root":"/agents/orders"},
{"client_id":"agent-billing","permissions":["read"],"namespace_root":"/agents/billing"}]}`

func TestParseExchangeConfigIsStrict(t *testing.T) {
	c, err := ParseExchangeConfig(strings.NewReader(goodExchangeConfig))
	if err != nil {
		t.Fatal(err)
	}
	if c.CredentialLifetime != 900 || !slices.Equal(c.Agents[0].Permissions, []string{"list", "read", "write"}) {
		t.Fatalf("defaults or sorting not applied: %+v", c)
	}
	refused := map[string][2]string{
		"unknown field":        {`"schema_version":1,`, `"schema_version":1,"extra":1,`},
		"schema":               {`"schema_version":1`, `"schema_version":2`},
		"http issuer":          {`"https://idp.example.test/realms`, `"http://idp.example.test/realms`},
		"issuer slash":         {`/realms/freightctl"`, `/realms/freightctl/"`},
		"unknown profile":      {`"keycloak"`, `"entra"`},
		"no profile":           {`"token_profile":"keycloak",`, ``},
		"empty audience":       {`"audience":"freightctl"`, `"audience":""`},
		"openid as scope":      {`"freightctl-exchange"`, `"openid"`},
		"scope with space":     {`"freightctl-exchange"`, `"freightctl exchange"`},
		"no manager":           {`"/s/m"`, `""`},
		"short lifetime":       {`"agents":`, `"credential_lifetime_seconds":30,"agents":`},
		"long lifetime":        {`"agents":`, `"credential_lifetime_seconds":7200,"agents":`},
		"duplicate client":     {`"agent-billing"`, `"agent-orders"`},
		"unknown permission":   {`["read"]`, `["read","root"]`},
		"relative root":        {`"/agents/billing"`, `"agents/billing"`},
		"control root":         {`"/agents/billing"`, `"/.freightctl"`},
		"client with space":    {`"agent-billing"`, `"agent billing"`},
		"trailing document":    {`"/agents/billing"}]}`, `"/agents/billing"}]} {}`},
		"bad tenant":           {`"11111111-1111-4111-8111-111111111111"`, `"tenant-one"`},
		"empty permission set": {`["read"]`, `[]`},
	}
	for name, edit := range refused {
		bad := strings.Replace(goodExchangeConfig, edit[0], edit[1], 1)
		if bad == goodExchangeConfig {
			t.Fatal("edit did not apply:", name)
		}
		if _, err := ParseExchangeConfig(strings.NewReader(bad)); !errors.Is(err, ErrExchangeConfiguration) {
			t.Error("accepted:", name)
		}
	}
	none := strings.Replace(goodExchangeConfig, `,
{"client_id":"agent-billing","permissions":["read"],"namespace_root":"/agents/billing"}`, ``, 1)
	none = strings.Replace(none, `"agents":[{"client_id":"agent-orders","permissions":["write","read","list"],"namespace_root":"/agents/orders"}]`, `"agents":[]`, 1)
	if _, err := ParseExchangeConfig(strings.NewReader(none)); !errors.Is(err, ErrExchangeConfiguration) {
		t.Fatal("an empty agent list must be refused")
	}
}

func TestValidateAccessClaimsKeycloakAndRFC9068(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	issuer, audience := "https://idp/realms/freightctl", "freightctl"
	keycloak := func() map[string]any {
		return map[string]any{"iss": issuer, "aud": []string{"account", "freightctl"}, "sub": "5f0c2a1e-service-account", "typ": "Bearer", "azp": "agent-orders",
			"client_id": "agent-orders", "jti": "trrtcc:1", "exp": now.Unix() + 300, "iat": now.Unix() - 5, "scope": "profile freightctl-exchange email"}
	}
	rfc := func() map[string]any {
		return map[string]any{"iss": issuer, "aud": "freightctl", "sub": "agent-orders", "client_id": "agent-orders", "jti": "j1",
			"exp": now.Unix() + 300, "iat": now.Unix() - 5, "scope": "freightctl-exchange"}
	}
	check := func(m map[string]any, typ, profile string) (*AccessClaims, error) {
		b, _ := json.Marshal(m)
		return validateAccessClaims(b, typ, profile, issuer, audience, now)
	}
	c, err := check(keycloak(), "JWT", ProfileKeycloak)
	if err != nil || c.ClientID != "agent-orders" || c.Subject != "5f0c2a1e-service-account" || !c.Expires.Equal(now.Add(300*time.Second)) ||
		!slices.Equal(c.Scopes, []string{"profile", "freightctl-exchange", "email"}) {
		t.Fatal(c, err)
	}
	if c, err := check(rfc(), "at+jwt", ProfileRFC9068); err != nil || c.ClientID != "agent-orders" {
		t.Fatal("RFC 9068 token refused:", err)
	}
	if _, err := check(rfc(), "application/AT+JWT", ProfileRFC9068); err != nil {
		t.Fatal("RFC 9068 media type form refused:", err)
	}
	m := keycloak()
	delete(m, "client_id")
	if _, err := check(m, "", ProfileKeycloak); err != nil {
		t.Fatal("Keycloak token without client_id or header typ refused:", err)
	}
	type edit struct {
		typ, profile string
		change       func(map[string]any)
	}
	refusedKeycloak := map[string]edit{
		"wrong issuer":           {"JWT", ProfileKeycloak, func(m map[string]any) { m["iss"] = issuer + "/" }},
		"other audience":         {"JWT", ProfileKeycloak, func(m map[string]any) { m["aud"] = "account" }},
		"no audience":            {"JWT", ProfileKeycloak, func(m map[string]any) { delete(m, "aud") }},
		"expired":                {"JWT", ProfileKeycloak, func(m map[string]any) { m["exp"] = now.Unix() }},
		"expired within skew":    {"JWT", ProfileKeycloak, func(m map[string]any) { m["exp"] = now.Unix() - 30 }},
		"issued in future":       {"JWT", ProfileKeycloak, func(m map[string]any) { m["iat"] = now.Unix() + 120 }},
		"exp before iat":         {"JWT", ProfileKeycloak, func(m map[string]any) { m["iat"] = now.Unix() + 30; m["exp"] = now.Unix() + 20 }},
		"overlong lifetime":      {"JWT", ProfileKeycloak, func(m map[string]any) { m["iat"] = now.Unix() - 1; m["exp"] = now.Unix() + 90000 }},
		"not yet valid":          {"JWT", ProfileKeycloak, func(m map[string]any) { m["nbf"] = now.Unix() + 120 }},
		"ID token":               {"JWT", ProfileKeycloak, func(m map[string]any) { m["typ"] = "ID" }},
		"nonce present":          {"JWT", ProfileKeycloak, func(m map[string]any) { m["nonce"] = "n1" }},
		"no payload typ":         {"JWT", ProfileKeycloak, func(m map[string]any) { delete(m, "typ") }},
		"at+jwt under keycloak":  {"at+jwt", ProfileKeycloak, func(map[string]any) {}},
		"no azp":                 {"JWT", ProfileKeycloak, func(m map[string]any) { delete(m, "azp") }},
		"client_id differs":      {"JWT", ProfileKeycloak, func(m map[string]any) { m["client_id"] = "agent-billing" }},
		"no subject":             {"JWT", ProfileKeycloak, func(m map[string]any) { delete(m, "sub") }},
		"control in subject":     {"JWT", ProfileKeycloak, func(m map[string]any) { m["sub"] = "a\nb" }},
		"no jti":                 {"JWT", ProfileKeycloak, func(m map[string]any) { delete(m, "jti") }},
		"scope not a string":     {"JWT", ProfileKeycloak, func(m map[string]any) { m["scope"] = []string{"freightctl-exchange"} }},
		"string exp":             {"JWT", ProfileKeycloak, func(m map[string]any) { m["exp"] = "never" }},
		"client with space":      {"JWT", ProfileKeycloak, func(m map[string]any) { m["azp"] = "agent orders"; delete(m, "client_id") }},
		"unknown profile":        {"JWT", "entra", func(map[string]any) {}},
		"too many audiences":     {"JWT", ProfileKeycloak, func(m map[string]any) { m["aud"] = slices.Repeat([]string{"freightctl"}, 17) }},
		"too many scopes":        {"JWT", ProfileKeycloak, func(m map[string]any) { m["scope"] = strings.Repeat("s ", 65) }},
		"missing iat":            {"JWT", ProfileKeycloak, func(m map[string]any) { delete(m, "iat") }},
		"empty audience list":    {"JWT", ProfileKeycloak, func(m map[string]any) { m["aud"] = []string{} }},
		"subject over 255 bytes": {"JWT", ProfileKeycloak, func(m map[string]any) { m["sub"] = strings.Repeat("s", 256) }},
	}
	for name, e := range refusedKeycloak {
		m := keycloak()
		e.change(m)
		if _, err := check(m, e.typ, e.profile); !errors.Is(err, ErrToken) {
			t.Error("accepted:", name)
		}
	}
	refusedRFC := map[string]edit{
		"JWT header":        {"JWT", ProfileRFC9068, func(map[string]any) {}},
		"no header typ":     {"", ProfileRFC9068, func(map[string]any) {}},
		"no client_id":      {"at+jwt", ProfileRFC9068, func(m map[string]any) { delete(m, "client_id"); m["azp"] = "agent-orders" }},
		"azp differs":       {"at+jwt", ProfileRFC9068, func(m map[string]any) { m["azp"] = "agent-billing" }},
		"nonce present":     {"at+jwt", ProfileRFC9068, func(m map[string]any) { m["nonce"] = "n1" }},
		"other audience":    {"at+jwt", ProfileRFC9068, func(m map[string]any) { m["aud"] = "other" }},
		"expired":           {"at+jwt", ProfileRFC9068, func(m map[string]any) { m["exp"] = now.Unix() - 1 }},
		"no jti":            {"at+jwt", ProfileRFC9068, func(m map[string]any) { delete(m, "jti") }},
		"no subject":        {"at+jwt", ProfileRFC9068, func(m map[string]any) { delete(m, "sub") }},
		"wrong issuer case": {"at+jwt", ProfileRFC9068, func(m map[string]any) { m["iss"] = "https://IDP/realms/freightctl" }},
	}
	for name, e := range refusedRFC {
		m := rfc()
		e.change(m)
		if _, err := check(m, e.typ, e.profile); !errors.Is(err, ErrToken) {
			t.Error("accepted:", name)
		}
	}
	m = keycloak()
	delete(m, "scope")
	if c, err := check(m, "JWT", ProfileKeycloak); err != nil || len(c.Scopes) != 0 {
		t.Fatal("an absent scope claim is no scopes, not an error:", err)
	}
}

func TestAgentAccountsAreSeparateFromPeople(t *testing.T) {
	c, err := ParseExchangeConfig(strings.NewReader(goodExchangeConfig))
	if err != nil {
		t.Fatal(err)
	}
	agent := &delegation.Provisioner{Kind: "oidc-agent", Source: c.Issuer, Manager: store.Scope{Tenant: c.Tenant, Partner: c.Partner}}
	person := *agent
	person.Kind = "oidc"
	// The same provider subject as a person and as an agent are two
	// accounts: an agent exchange can never rotate a person's credential.
	if agent.AccountID("s1") == person.AccountID("s1") || agent.AccountID("s1") != agent.AccountID("s1") {
		t.Fatal("agent and person account IDs must differ and be stable")
	}
	if got := agent.Label("agent-orders", "s1"); got != "oidc-agent agent-orders" {
		t.Fatal(got)
	}
}

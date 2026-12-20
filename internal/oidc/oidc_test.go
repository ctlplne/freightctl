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

const goodConfig = `{"schema_version":1,"tenant":"11111111-1111-4111-8111-111111111111","partner":"22222222-2222-4222-8222-222222222222","issuer":"https://idp.example.test/dex",
"client_id":"freightctl","client_secret_reference":"/s/c","redirect_url":"https://files.example.test/v1/oidc/callback",
"manager_token_reference":"/s/m","cookie_key_reference":"/s/k","extra_scopes":["email","groups"],
"roles":[{"group":"operators","permissions":["write","read","list"],"namespace_root":"/ops"},
{"group":"auditors","permissions":["read","audit_read"],"namespace_root":"/ops"},
{"group":"finance","permissions":["read"],"namespace_root":"/finance"}]}`

func TestParseConfigIsStrict(t *testing.T) {
	c, err := ParseConfig(strings.NewReader(goodConfig))
	if err != nil {
		t.Fatal(err)
	}
	if c.GroupsClaim != "groups" || c.AccountLifetime != 900 || !slices.Equal(c.Roles[0].Permissions, []string{"list", "read", "write"}) {
		t.Fatalf("defaults or sorting not applied: %+v", c)
	}
	refused := map[string][2]string{
		"unknown field":         {`"schema_version":1,`, `"schema_version":1,"extra":1,`},
		"http issuer":           {`https://idp.example.test/dex"`, `http://idp.example.test/dex"`},
		"issuer trailing slash": {`https://idp.example.test/dex"`, `https://idp.example.test/dex/"`},
		"redirect path":         {`/v1/oidc/callback`, `/v1/oidc/other`},
		"redirect query":        {`/v1/oidc/callback"`, `/v1/oidc/callback?x=1"`},
		"unknown permission":    {`"read","audit_read"`, `"read","root"`},
		"duplicate permission":  {`"read","audit_read"`, `"read","read"`},
		"duplicate group":       {`"group":"finance"`, `"group":"operators"`},
		"relative root":         {`"/finance"`, `"finance"`},
		"control root":          {`"/finance"`, `"/.freightctl"`},
		"openid as extra scope": {`"email","groups"`, `"email","openid"`},
		"schema":                {`"schema_version":1`, `"schema_version":2`},
		"trailing document":     {`"/finance"}]}`, `"/finance"}]} {}`},
		"short lifetime":        {`"roles":`, `"account_lifetime_seconds":5,"roles":`},
		"no client secret":      {`"client_secret_reference":"/s/c"`, `"client_secret_reference":""`},
		"acr with a space":      {`"roles":`, `"require_acr":["gold standard"],"roles":`},
		"empty acr":             {`"roles":`, `"require_acr":[""],"roles":`},
		"duplicate acr":         {`"roles":`, `"require_acr":["gold","gold"],"roles":`},
		"nine acr values":       {`"roles":`, `"require_acr":["a","b","c","d","e","f","g","h","i"],"roles":`},
		"amr with a space":      {`"roles":`, `"require_amr":["one time"],"roles":`},
		"empty amr":             {`"roles":`, `"require_amr":[""],"roles":`},
		"duplicate amr":         {`"roles":`, `"require_amr":["otp","otp"],"roles":`},
		"long amr":              {`"roles":`, `"require_amr":["` + strings.Repeat("a", 65) + `"],"roles":`},
	}
	for name, edit := range refused {
		bad := strings.Replace(goodConfig, edit[0], edit[1], 1)
		if bad == goodConfig {
			t.Fatal("edit did not apply:", name)
		}
		if _, err := ParseConfig(strings.NewReader(bad)); !errors.Is(err, ErrConfiguration) {
			t.Fatal("accepted:", name)
		}
	}
}

func TestDelegateUnionsOneRootAndRefusesTheRest(t *testing.T) {
	c, err := ParseConfig(strings.NewReader(goodConfig))
	if err != nil {
		t.Fatal(err)
	}
	perms, root, err := c.delegate([]string{"operators", "auditors", "unrelated"})
	if err != nil || root != "/ops" || !slices.Equal(perms, []string{"audit_read", "list", "read", "write"}) {
		t.Fatal(perms, root, err)
	}
	if _, _, err := c.delegate([]string{"operators", "finance"}); !errors.Is(err, ErrAmbiguousRole) {
		t.Fatal("two roots must be refused, got", err)
	}
	if _, _, err := c.delegate([]string{"Operators"}); !errors.Is(err, ErrNoRole) {
		t.Fatal("group names are exact, got", err)
	}
	if _, _, err := c.delegate(nil); !errors.Is(err, ErrNoRole) {
		t.Fatal("no groups must be refused, got", err)
	}
}

func TestRequireACRIsAskedForAndParsed(t *testing.T) {
	c, err := ParseConfig(strings.NewReader(strings.Replace(goodConfig, `"roles":`, `"require_acr":["gold","urn:example:mfa"],"roles":`, 1)))
	if err != nil || !slices.Equal(c.RequireACR, []string{"gold", "urn:example:mfa"}) {
		t.Fatal(c, err)
	}
	if plain, err := ParseConfig(strings.NewReader(goodConfig)); err != nil || plain.RequireACR != nil || plain.RequireAMR != nil {
		t.Fatal("a config without require_acr or require_amr requires nothing", plain, err)
	}
	c, err = ParseConfig(strings.NewReader(strings.Replace(goodConfig, `"roles":`, `"require_amr":["otp","mfa"],"roles":`, 1)))
	if err != nil || !slices.Equal(c.RequireAMR, []string{"otp", "mfa"}) {
		t.Fatal(c, err)
	}
}

func TestValidateClaimsAppliesCoreRules(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	base := func() map[string]any {
		return map[string]any{"iss": "https://idp", "aud": "app", "sub": "u1", "nonce": "n1", "exp": now.Unix() + 300, "iat": now.Unix() - 5,
			"email": "ana@example.test", "groups": []string{"operators"}}
	}
	check := func(m map[string]any) (*Claims, error) {
		b, _ := json.Marshal(m)
		return validateClaims(b, "https://idp", "app", "n1", "groups", now)
	}
	c, err := check(base())
	if err != nil || c.Subject != "u1" || c.Email != "ana@example.test" || !slices.Equal(c.Groups, []string{"operators"}) {
		t.Fatal(c, err)
	}
	m := base()
	m["aud"] = []string{"other", "app"}
	m["azp"] = "app"
	if _, err := check(m); err != nil {
		t.Fatal("multi-audience with azp refused:", err)
	}
	refused := map[string]func(map[string]any){
		"wrong issuer":          func(m map[string]any) { m["iss"] = "https://idp/" },
		"other audience":        func(m map[string]any) { m["aud"] = "other" },
		"multi-aud without azp": func(m map[string]any) { m["aud"] = []string{"app", "other"} },
		"wrong azp":             func(m map[string]any) { m["azp"] = "other" },
		"expired":               func(m map[string]any) { m["exp"] = now.Unix() - 61 },
		"issued in future":      func(m map[string]any) { m["iat"] = now.Unix() + 120 },
		"not yet valid":         func(m map[string]any) { m["nbf"] = now.Unix() + 120 },
		"replayed nonce":        func(m map[string]any) { m["nonce"] = "n0" },
		"missing nonce":         func(m map[string]any) { delete(m, "nonce") },
		"missing subject":       func(m map[string]any) { delete(m, "sub") },
		"overlong lifetime":     func(m map[string]any) { m["exp"] = now.Unix() + 90000; m["iat"] = now.Unix() - 1 },
		"groups not a list":     func(m map[string]any) { m["groups"] = "operators" },
		"string exp":            func(m map[string]any) { m["exp"] = "never" },
	}
	for name, edit := range refused {
		m := base()
		edit(m)
		if _, err := check(m); !errors.Is(err, ErrToken) {
			t.Fatal("accepted:", name)
		}
	}
	m = base()
	delete(m, "groups")
	if c, err := check(m); err != nil || len(c.Groups) != 0 {
		t.Fatal("absent groups claim is no groups, not an error:", err)
	}
	// acr is read exactly: a string without spaces. Absent or malformed, it
	// is none, and the token is still valid.
	m = base()
	m["acr"] = "gold"
	if c, err := check(m); err != nil || c.ACR != "gold" {
		t.Fatal("acr not read:", c, err)
	}
	if c, err := check(base()); err != nil || c.ACR != "" {
		t.Fatal("absent acr is empty:", c, err)
	}
	for _, odd := range []any{2, "gold standard", "", []string{"gold"}, strings.Repeat("a", 256)} {
		m = base()
		m["acr"] = odd
		if c, err := check(m); err != nil || c.ACR != "" {
			t.Fatal("malformed acr must count as none", odd, c, err)
		}
	}
	// amr keeps its well-formed entries; anything else is no methods.
	m = base()
	m["amr"] = []any{"pwd", "otp", "one time", ""}
	if c, err := check(m); err != nil || !slices.Equal(c.AMR, []string{"pwd", "otp"}) {
		t.Fatal("amr not read:", c, err)
	}
	for _, odd := range []any{"otp", 3, map[string]string{"m": "otp"}, make([]string, 33), []any{"otp", 7}} {
		m = base()
		m["amr"] = odd
		if c, err := check(m); err != nil || len(c.AMR) != 0 {
			t.Fatal("malformed amr must count as none", odd, c, err)
		}
	}
}

func TestAccountIDIsStableAndScoped(t *testing.T) {
	c, err := ParseConfig(strings.NewReader(goodConfig))
	if err != nil {
		t.Fatal(err)
	}
	p := &delegation.Provisioner{Kind: "oidc", Source: c.Issuer, Manager: store.Scope{Tenant: c.Tenant, Partner: c.Partner}}
	a, b := p.AccountID("u1"), p.AccountID("u1")
	other, ldap := *p, *p
	other.Manager.Partner = "33333333-3333-4333-8333-333333333333"
	ldap.Kind = "ldap"
	if a != b || a == p.AccountID("u2") || a == other.AccountID("u1") || a == ldap.AccountID("u1") || len(a) != 36 || a[14] != '4' {
		t.Fatal(a, b)
	}
	// The OIDC account ID derivation is unchanged by the move to delegation.
	// The derivation is pinned (independently computed with Python hashlib)
	// so moving it into delegation cannot re-key existing accounts.
	if a != "715da20d-93cd-48b7-95eb-3ecc1a74f0d7" {
		t.Fatal("account id derivation changed:", a)
	}
	if got := p.Label("bad\nname", "u1"); !strings.HasPrefix(got, "oidc subject ") {
		t.Fatal("control characters must not reach the label:", got)
	}
}

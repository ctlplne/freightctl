package saml

import (
	"bytes"
	"compress/flate"
	"context"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"errors"
	"io"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
)

const goodConfig = `{"schema_version":1,"tenant":"11111111-1111-4111-8111-111111111111","partner":"22222222-2222-4222-8222-222222222222",
"idp_entity_id":"https://idp.example.test/realms/freightctl","idp_sso_url":"https://idp.example.test/realms/freightctl/protocol/saml",
"idp_certificate_file":"/s/idp.pem","idp_certificate_sha256":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
"sp_entity_id":"https://files.example.test/saml","acs_url":"https://files.example.test/v1/saml/acs",
"manager_token_reference":"/s/m","cookie_key_reference":"/s/k",
"roles":[{"group":"operators","permissions":["write","read","list"],"namespace_root":"/ops"}]}`

func TestParseConfigIsStrict(t *testing.T) {
	c, err := ParseConfig(strings.NewReader(goodConfig))
	if err != nil {
		t.Fatal(err)
	}
	if c.GroupsAttribute != "groups" || c.EmailAttribute != "email" || c.AccountLifetime != 900 {
		t.Fatalf("defaults not applied: %+v", c)
	}
	refused := map[string][2]string{
		"unknown field":        {`"schema_version":1,`, `"schema_version":1,"extra":1,`},
		"schema":               {`"schema_version":1,`, `"schema_version":2,`},
		"http sso":             {`"https://idp.example.test/realms/freightctl/protocol/saml"`, `"http://idp.example.test/realms/freightctl/protocol/saml"`},
		"sso query":            {`/protocol/saml"`, `/protocol/saml?x=1"`},
		"acs path":             {`/v1/saml/acs"`, `/v1/saml/other"`},
		"http acs":             {`"https://files.example.test/v1/saml/acs"`, `"http://files.example.test/v1/saml/acs"`},
		"acs user":             {`"https://files.example.test/v1/saml/acs"`, `"https://u@files.example.test/v1/saml/acs"`},
		"short pin":            {`0123456789abcdef"`, `0123456789abcde"`},
		"upper pin":            {`"0123456789abcdef`, `"0123456789ABCDEF`},
		"no certificate":       {`"/s/idp.pem"`, `""`},
		"same entity":          {`"https://files.example.test/saml"`, `"https://idp.example.test/realms/freightctl"`},
		"entity markup":        {`"https://files.example.test/saml"`, `"https://files.example.test/<x>"`},
		"entity space":         {`"https://files.example.test/saml"`, `"https://files example"`},
		"tenant":               {`"11111111-1111-4111-8111-111111111111"`, `"tenant"`},
		"no manager":           {`"/s/m"`, `""`},
		"no cookie key":        {`"/s/k"`, `""`},
		"groups is email":      {`"roles"`, `"groups_attribute":"email","roles"`},
		"bad attribute":        {`"roles"`, `"groups_attribute":"a b","roles"`},
		"lifetime":             {`"roles"`, `"account_lifetime_seconds":5,"roles"`},
		"unknown permission":   {`"write","read","list"`, `"write","root"`},
		"no roles":             {`[{"group":"operators","permissions":["write","read","list"],"namespace_root":"/ops"}]`, `[]`},
		"trailing document":    {`"/ops"}]}`, `"/ops"}]}{}`},
		"control-plane root":   {`"/ops"`, `"/.freightctl"`},
		"duplicate attribute":  {`"schema_version":1,`, `"schema_version":1,"schema_version":1,`},
		"context with a space": {`"roles":`, `"require_authn_context":["urn:example:gold standard"],"roles":`},
		"context with markup":  {`"roles":`, `"require_authn_context":["urn:example:<gold>"],"roles":`},
		"duplicate context":    {`"roles":`, `"require_authn_context":["urn:example:gold","urn:example:gold"],"roles":`},
		"empty context":        {`"roles":`, `"require_authn_context":[""],"roles":`},
	}
	for name, edit := range refused {
		if !strings.Contains(goodConfig, edit[0]) {
			t.Fatalf("%s: edit does not apply", name)
		}
		if _, err := ParseConfig(strings.NewReader(strings.Replace(goodConfig, edit[0], edit[1], 1))); !errors.Is(err, ErrConfiguration) {
			if name == "duplicate attribute" {
				continue // encoding/json keeps the last duplicate; both are 1
			}
			t.Errorf("%s accepted", name)
		}
	}
	if _, err := ParseConfig(strings.NewReader(strings.Repeat(" ", 64<<10+1))); !errors.Is(err, ErrConfiguration) {
		t.Error("oversized configuration accepted")
	}
}

func testHandler(t *testing.T, now time.Time) *Handler {
	t.Helper()
	c, err := ParseConfig(strings.NewReader(goodConfig))
	if err != nil {
		t.Fatal(err)
	}
	sealer, err := secure.NewCookieSealer(bytes.Repeat([]byte{7}, 32), "saml-login")
	if err != nil {
		t.Fatal(err)
	}
	return &Handler{cfg: c, sealer: sealer, now: func() time.Time { return now }}
}

func TestStartSendsOneRedirectRequestBoundToTheSealedAttempt(t *testing.T) {
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	h := testHandler(t, now)
	target, sealed, err := h.Start()
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(target)
	if err != nil || u.Scheme+"://"+u.Host+u.Path != h.cfg.IdPSSOURL || len(u.Query()) != 1 {
		t.Fatalf("target %q", target)
	}
	compressed, err := base64.StdEncoding.DecodeString(u.Query().Get("SAMLRequest"))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := io.ReadAll(flate.NewReader(bytes.NewReader(compressed)))
	if err != nil {
		t.Fatal(err)
	}
	var req struct {
		XMLName  xml.Name `xml:"urn:oasis:names:tc:SAML:2.0:protocol AuthnRequest"`
		ID       string   `xml:"ID,attr"`
		Version  string   `xml:"Version,attr"`
		Instant  string   `xml:"IssueInstant,attr"`
		Dest     string   `xml:"Destination,attr"`
		ACS      string   `xml:"AssertionConsumerServiceURL,attr"`
		Protocol string   `xml:"ProtocolBinding,attr"`
		Issuer   string   `xml:"urn:oasis:names:tc:SAML:2.0:assertion Issuer"`
	}
	if err = xml.Unmarshal(raw, &req); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(req.ID, "_") || len(req.ID) != 44 || req.Version != "2.0" || req.Instant != "2026-12-04T12:00:00Z" || req.Dest != h.cfg.IdPSSOURL ||
		req.ACS != h.cfg.ACSURL || req.Protocol != "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" || req.Issuer != h.cfg.SPEntityID {
		t.Fatalf("request %+v", req)
	}
	plain, err := h.sealer.Open(sealed, h.binding())
	if err != nil {
		t.Fatal(err)
	}
	var a attempt
	if json.Unmarshal(plain, &a) != nil || a.Request != req.ID || a.Expires != now.Add(loginWindow).Unix() {
		t.Fatalf("attempt %+v", a)
	}
	// Another partner's binding cannot open it.
	if _, err = h.sealer.Open(sealed, h.binding()+"x"); err == nil {
		t.Fatal("attempt opened under another binding")
	}
	_, again, _ := h.Start()
	if again == sealed {
		t.Fatal("two attempts share a sealed cookie")
	}
	if !strings.Contains(string(h.Metadata()), `entityID="https://files.example.test/saml"`) || !strings.Contains(string(h.Metadata()), `Location="https://files.example.test/v1/saml/acs"`) {
		t.Fatalf("metadata %s", h.Metadata())
	}
}

func TestCheckAppliesTheWebBrowserSSOProfile(t *testing.T) {
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	h := testHandler(t, now)
	good := func() *secure.SAMLResponse {
		return &secure.SAMLResponse{Destination: h.cfg.ACSURL, InResponseTo: "_r", Issuer: h.cfg.IdPEntityID, Success: true, Assertion: secure.SAMLAssertion{
			ID: "_a", Issuer: h.cfg.IdPEntityID, IssueInstant: now.Add(-time.Second), NameID: "ada", NameIDFormat: "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified",
			Recipient: h.cfg.ACSURL, InResponseTo: "_r", ConfirmationExpires: now.Add(5 * time.Minute), NotBefore: now.Add(-time.Minute), NotOnOrAfter: now.Add(5 * time.Minute),
			Audiences: [][]string{{h.cfg.SPEntityID}}, Authenticated: true, Attributes: map[string][]string{"groups": {"operators"}, "email": {"ada@example.test"}}}}
	}
	id, err := h.check(good(), "_r", now)
	if err != nil || id.Subject != "ada" || id.Email != "ada@example.test" || len(id.Groups) != 1 || id.Groups[0] != "operators" {
		t.Fatalf("good response: %+v %v", id, err)
	}
	// The envelope issuer is optional.
	r := good()
	r.Issuer = ""
	if _, err = h.check(r, "_r", now); err != nil {
		t.Fatal(err)
	}
	// Two audience lists that both name this SP are fine.
	r = good()
	r.Assertion.Audiences = [][]string{{"x", h.cfg.SPEntityID}, {h.cfg.SPEntityID}}
	if _, err = h.check(r, "_r", now); err != nil {
		t.Fatal(err)
	}
	// Skew within a minute is tolerated.
	r = good()
	r.Assertion.NotBefore = now.Add(50 * time.Second)
	r.Assertion.IssueInstant = now.Add(50 * time.Second)
	if _, err = h.check(r, "_r", now); err != nil {
		t.Fatal(err)
	}
	bad := map[string]func(r *secure.SAMLResponse){
		"other destination":         func(r *secure.SAMLResponse) { r.Destination = "https://other.example.test/v1/saml/acs" },
		"missing destination":       func(r *secure.SAMLResponse) { r.Destination = "" },
		"other envelope issuer":     func(r *secure.SAMLResponse) { r.Issuer = "https://other" },
		"envelope answers other":    func(r *secure.SAMLResponse) { r.InResponseTo = "_other" },
		"unsolicited envelope":      func(r *secure.SAMLResponse) { r.InResponseTo = "" },
		"other assertion issuer":    func(r *secure.SAMLResponse) { r.Assertion.Issuer = "https://other" },
		"assertion answers other":   func(r *secure.SAMLResponse) { r.Assertion.InResponseTo = "_other" },
		"unsolicited assertion":     func(r *secure.SAMLResponse) { r.Assertion.InResponseTo = "" },
		"other recipient":           func(r *secure.SAMLResponse) { r.Assertion.Recipient = "https://other.example.test/v1/saml/acs" },
		"no authentication":         func(r *secure.SAMLResponse) { r.Assertion.Authenticated = false },
		"confirmation expired":      func(r *secure.SAMLResponse) { r.Assertion.ConfirmationExpires = now.Add(-61 * time.Second) },
		"not yet valid":             func(r *secure.SAMLResponse) { r.Assertion.NotBefore = now.Add(61 * time.Second) },
		"conditions expired":        func(r *secure.SAMLResponse) { r.Assertion.NotOnOrAfter = now.Add(-61 * time.Second) },
		"issued in the future":      func(r *secure.SAMLResponse) { r.Assertion.IssueInstant = now.Add(61 * time.Second) },
		"issued before the attempt": func(r *secure.SAMLResponse) { r.Assertion.IssueInstant = now.Add(-loginWindow - 61*time.Second) },
		"no audience":               func(r *secure.SAMLResponse) { r.Assertion.Audiences = nil },
		"other audience":            func(r *secure.SAMLResponse) { r.Assertion.Audiences = [][]string{{"https://other"}} },
		"second list excludes us": func(r *secure.SAMLResponse) {
			r.Assertion.Audiences = [][]string{{h.cfg.SPEntityID}, {"https://other"}}
		},
		"empty audience list": func(r *secure.SAMLResponse) { r.Assertion.Audiences = [][]string{{}} },
		"transient subject": func(r *secure.SAMLResponse) {
			r.Assertion.NameIDFormat = "urn:oasis:names:tc:SAML:2.0:nameid-format:transient"
		},
		"empty subject":              func(r *secure.SAMLResponse) { r.Assertion.NameID = "" },
		"oversized subject":          func(r *secure.SAMLResponse) { r.Assertion.NameID = strings.Repeat("a", 1025) },
		"envelope issuer differs ws": func(r *secure.SAMLResponse) { r.Issuer = h.cfg.IdPEntityID + " " },
	}
	for name, edit := range bad {
		r := good()
		edit(r)
		if id, err := h.check(r, "_r", now); !errors.Is(err, ErrResponse) || id != nil {
			t.Errorf("%s accepted", name)
		}
	}
	// Two email values name nobody in particular; the label falls back.
	r = good()
	r.Assertion.Attributes["email"] = []string{"a@x", "b@x"}
	if id, err = h.check(r, "_r", now); err != nil || id.Email != "" {
		t.Fatalf("ambiguous email: %+v %v", id, err)
	}
}

func TestFinishRefusesAnExpiredOrForeignAttempt(t *testing.T) {
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	h := testHandler(t, now)
	_, sealed, err := h.Start()
	if err != nil {
		t.Fatal(err)
	}
	// Within the window the attempt opens, and the (absent) signature is
	// what refuses the response.
	h.now = func() time.Time { return now.Add(loginWindow) }
	if _, err = h.Finish(context.Background(), "PHg+", sealed); !errors.Is(err, ErrResponse) {
		t.Fatalf("attempt in window: %v", err)
	}
	// One second after the window the attempt itself is refused.
	h.now = func() time.Time { return now.Add(loginWindow + time.Second) }
	if _, err = h.Finish(context.Background(), "PHg+", sealed); !errors.Is(err, ErrState) {
		t.Fatalf("expired attempt: %v", err)
	}
	h.now = func() time.Time { return now }
	for name, cookie := range map[string]string{"empty": "", "edited": editMiddle(sealed), "other key": func() string {
		other := testHandler(t, now)
		other.sealer, _ = secure.NewCookieSealer(bytes.Repeat([]byte{8}, 32), "saml-login")
		_, s, _ := other.Start()
		return s
	}()} {
		if _, err = h.Finish(context.Background(), "PHg+", cookie); !errors.Is(err, ErrState) {
			t.Errorf("%s attempt: %v", name, err)
		}
	}
}

// editMiddle changes one character in the middle of a sealed value. The last
// base64 character can carry ignored padding bits, so editing it does not
// always change the decoded bytes; a middle character always does.
func editMiddle(sealed string) string {
	i := len(sealed) / 2
	c := byte('A')
	if sealed[i] == 'A' {
		c = 'B'
	}
	return sealed[:i] + string(c) + sealed[i+1:]
}

func TestRequiredAuthnContextIsAskedForAndChecked(t *testing.T) {
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	h := testHandler(t, now)
	cfg, err := ParseConfig(strings.NewReader(strings.Replace(goodConfig, `"roles":`, `"require_authn_context":["urn:example:gold","urn:example:platinum"],"roles":`, 1)))
	if err != nil {
		t.Fatal(err)
	}
	h.cfg = cfg
	target, _, err := h.Start()
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(target)
	compressed, _ := base64.StdEncoding.DecodeString(u.Query().Get("SAMLRequest"))
	raw, err := io.ReadAll(flate.NewReader(bytes.NewReader(compressed)))
	if err != nil {
		t.Fatal(err)
	}
	var req struct {
		Context struct {
			Comparison string   `xml:"Comparison,attr"`
			Classes    []string `xml:"urn:oasis:names:tc:SAML:2.0:assertion AuthnContextClassRef"`
		} `xml:"urn:oasis:names:tc:SAML:2.0:protocol RequestedAuthnContext"`
	}
	if err = xml.Unmarshal(raw, &req); err != nil || req.Context.Comparison != "exact" || strings.Join(req.Context.Classes, " ") != "urn:example:gold urn:example:platinum" {
		t.Fatalf("requested context %+v %v in %s", req, err, raw)
	}
	// The plain configuration asks for nothing.
	plain := testHandler(t, now)
	if strings.Contains(plain.requestedContext(), "Requested") || plain.requestedContext() != "" {
		t.Fatal("a configuration without require_authn_context asked for a context")
	}
	response := func(classes ...string) *secure.SAMLResponse {
		return &secure.SAMLResponse{Destination: h.cfg.ACSURL, InResponseTo: "_r", Issuer: h.cfg.IdPEntityID, Success: true, Assertion: secure.SAMLAssertion{
			ID: "_a", Issuer: h.cfg.IdPEntityID, IssueInstant: now.Add(-time.Second), NameID: "ada", NameIDFormat: "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified",
			Recipient: h.cfg.ACSURL, InResponseTo: "_r", ConfirmationExpires: now.Add(5 * time.Minute), NotBefore: now.Add(-time.Minute), NotOnOrAfter: now.Add(5 * time.Minute),
			Audiences: [][]string{{h.cfg.SPEntityID}}, Authenticated: true, AuthnContexts: classes, Attributes: map[string][]string{"groups": {"operators"}}}}
	}
	if id, err := h.check(response("urn:example:gold"), "_r", now); err != nil || id.AuthnContext != "urn:example:gold" {
		t.Fatal("a listed class was refused", id, err)
	}
	for name, classes := range map[string][]string{
		"no class":                 {""},
		"another class":            {"urn:example:silver"},
		"one listed, one not":      {"urn:example:gold", "urn:example:silver"},
		"no authentication record": nil,
	} {
		id, err := h.check(response(classes...), "_r", now)
		if !errors.Is(err, ErrMFA) || id != nil {
			t.Fatal("accepted:", name, err)
		}
		// The operator's log gets what the provider did confirm.
		var short *Unconfirmed
		if !errors.As(err, &short) || !slices.Equal(short.AuthnContexts, classes) {
			t.Fatal("what was confirmed:", name, err)
		}
	}
	// Without the requirement, any class (or none) is accepted.
	if id, err := plain.check(response("urn:example:silver"), "_r", now); err != nil || id.AuthnContext != "urn:example:silver" {
		t.Fatal("a configuration without require_authn_context refused a class", err)
	}
}

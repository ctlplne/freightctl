package ldap

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"
)

// The filter for uid "a*)(x" is a plain equality value, not filter syntax:
// the bytes are an AND [0] of two equalityMatch [3] assertions.
func TestFilterEncodingIsStructuredNotTextual(t *testing.T) {
	got := hex.EncodeToString(And(Equal("objectClass", "person"), Equal("uid", "a*)(x")).encode())
	want := "a0" + "25" +
		"a3" + "15" + "040b" + hex.EncodeToString([]byte("objectClass")) + "0406" + hex.EncodeToString([]byte("person")) +
		"a3" + "0c" + "0403" + hex.EncodeToString([]byte("uid")) + "0405" + hex.EncodeToString([]byte("a*)(x"))
	if got != want {
		t.Fatalf("filter\n got %s\nwant %s", got, want)
	}
}

func TestBERLengthsAndIntegers(t *testing.T) {
	for _, n := range []int{0, 1, 127, 128, 255, 256, 65535, 65536} {
		b := tlv(0x04, make([]byte, n))
		e, rest, err := parse(b)
		if err != nil || len(rest) != 0 || len(e.content) != n {
			t.Fatal(n, err)
		}
		r, err := readElement(bufio.NewReader(bytes.NewReader(b)))
		if err != nil || len(r.content) != n {
			t.Fatal("stream", n, err)
		}
	}
	for _, v := range []int64{0, 3, 127, 128, 255, 256, 1 << 20} {
		e, _, err := parse(integer(0x02, v))
		got, err2 := e.int()
		if err != nil || err2 != nil || got != v {
			t.Fatal(v, got, err, err2)
		}
	}
	for _, bad := range [][]byte{{0x04}, {0x1f, 0x00}, {0x04, 0x85, 1, 1, 1, 1, 1}, {0x04, 0x05, 1}, {0x04, 0x80}} {
		if _, _, err := parse(bad); err == nil {
			t.Fatalf("accepted %x", bad)
		}
	}
	if _, err := readElement(bufio.NewReader(bytes.NewReader([]byte{0x30, 0x83, 0x7f, 0xff, 0xff}))); err == nil {
		t.Fatal("accepted an 8 MiB message length")
	}
}

func TestEntryDecoding(t *testing.T) {
	op := tlv(tagSearchEntry, concat(str("uid=ana,ou=people,dc=x"), seq(
		seq(str("entryUUID"), tlv(0x31, str("0f6b0b0e-1111-2222-3333-444455556666"))),
		seq(str("mail"), tlv(0x31, concat(str("a@x"), str("b@x")))),
	)))
	e, _, err := parse(op)
	if err != nil {
		t.Fatal(err)
	}
	got, err := entry(e)
	if err != nil || got.DN != "uid=ana,ou=people,dc=x" || len(got.Attrs["entryuuid"]) != 1 || len(got.Attrs["mail"]) != 2 {
		t.Fatal(got, err)
	}
	if _, ok := single(got, "mail"); ok {
		t.Fatal("a two-valued attribute is not a single value")
	}
	if id, ok := single(got, "entryUUID"); !ok || id != "0f6b0b0e-1111-2222-3333-444455556666" {
		t.Fatal(id)
	}
	bad := tlv(tagSearchEntry, concat(str("dn"), seq(seq(str("mail"), tlv(0x31, tlv(0x02, []byte{1}))))))
	e, _, _ = parse(bad)
	if _, err := entry(e); !errors.Is(err, errProtocol) {
		t.Fatal("non-octet attribute value accepted")
	}
}

const goodConfig = `{"schema_version":1,"tenant":"11111111-1111-4111-8111-111111111111","partner":"22222222-2222-4222-8222-222222222222",
"url":"ldaps://ldap.example.test:636","bind_dn":"cn=reader,dc=example,dc=test","bind_password_reference":"/s/b",
"user_base_dn":"ou=people,dc=example,dc=test","group_base_dn":"ou=groups,dc=example,dc=test","manager_token_reference":"/s/m",
"roles":[{"group":"operators","permissions":["read","list"],"namespace_root":"/"}]}`

func TestParseConfigIsStrict(t *testing.T) {
	c, err := ParseConfig(strings.NewReader(goodConfig))
	if err != nil {
		t.Fatal(err)
	}
	if c.UsernameAttribute != "uid" || c.IDAttribute != "entryUUID" || c.GroupMemberAttr != "member" || c.AccountLifetime != 900 {
		t.Fatalf("defaults: %+v", c)
	}
	refused := map[string][2]string{
		"plaintext ldap":     {`ldaps://ldap`, `ldap://ldap`},
		"url path":           {`:636"`, `:636/dc=x"`},
		"url query":          {`:636"`, `:636?x"`},
		"unknown field":      {`"schema_version":1,`, `"schema_version":1,"starttls":true,`},
		"empty bind dn":      {`"cn=reader,dc=example,dc=test"`, `""`},
		"control in base dn": {`"ou=people,dc=example,dc=test"`, `"ou=people\n,dc=example"`},
		"attribute syntax":   {`"bind_dn"`, `"username_attribute":"uid)(x","bind_dn"`},
		"unknown permission": {`"read","list"`, `"read","root"`},
		"no roles":           {`[{"group":"operators","permissions":["read","list"],"namespace_root":"/"}]`, `[]`},
		"long lifetime":      {`"roles"`, `"account_lifetime_seconds":90000,"roles"`},
		"schema":             {`"schema_version":1`, `"schema_version":2`},
	}
	for name, e := range refused {
		bad := strings.Replace(goodConfig, e[0], e[1], 1)
		if bad == goodConfig {
			t.Fatal("edit did not apply:", name)
		}
		if _, err := ParseConfig(strings.NewReader(bad)); !errors.Is(err, ErrConfiguration) {
			t.Fatal("accepted:", name)
		}
	}
}

func TestPasswordGuessingIsThrottledPerUsername(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	a := &Authenticator{failures: map[string]*failures{}, now: func() time.Time { return now }}
	for range maxFailures {
		if a.throttled("ana") {
			t.Fatal("locked too early")
		}
		a.record("ana", true)
	}
	if !a.throttled("ana") || a.throttled("ben") {
		t.Fatal("lock must apply to ana only")
	}
	now = now.Add(failureWindow)
	if a.throttled("ana") {
		t.Fatal("lock must lapse after the window")
	}
	a.record("ana", true)
	a.record("ana", false)
	if _, ok := a.failures["ana"]; ok {
		t.Fatal("a success clears the count")
	}
	// Inputs the directory never sees.
	for _, c := range []struct{ user, pw string }{{"ana", ""}, {"a*)(uid=*", "x"}, {"", "x"}, {"ana", "a\x00b"}, {strings.Repeat("a", 129), "x"}} {
		if _, err := a.SignIn(t.Context(), c.user, []byte(c.pw), "k"); !errors.Is(err, ErrInput) {
			t.Fatalf("%q accepted: %v", c.user, err)
		}
	}
}

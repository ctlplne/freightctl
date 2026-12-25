package egress

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

const tenant, other = "11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222"

func rules(t *testing.T, list ...Rule) *Rules {
	t.Helper()
	r, err := New(list)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// What each address is, and what the standard and the widest possible rules
// make of it.
func TestAddressesAreJudgedByWhereTheyLead(t *testing.T) {
	widest := rules(t, Rule{Network: "0.0.0.0/0"}, Rule{Network: "::/0"}, Rule{Network: Public}, Rule{Network: Loopback})
	for address, want := range map[string]struct {
		class            string
		standard, widest bool
	}{
		"8.8.8.8":                {Public, true, true},
		"2606:4700::1111":        {Public, true, true},
		"127.0.0.1":              {Loopback, true, true},
		"127.9.9.9":              {Loopback, true, true},
		"::1":                    {Loopback, true, true},
		"::ffff:127.0.0.1":       {Loopback, true, true},
		"::ffff:8.8.8.8":         {Public, true, true},
		"10.1.2.3":               {"a private network", false, true},
		"::ffff:10.1.2.3":        {"a private network", false, true},
		"172.16.0.1":             {"a private network", false, true},
		"172.32.0.1":             {Public, true, true},
		"192.168.1.1":            {"a private network", false, true},
		"100.64.0.1":             {"a carrier's shared network", false, true},
		"fd00::1":                {"a private network", false, true},
		"64:ff9b::a01:203":       {"a translated IPv4 address", false, true},
		"2002:a01:203::1":        {"a tunnelled IPv4 address", false, true},
		"::a01:203":              {"an embedded IPv4 address", false, true},
		"169.254.169.254":        {"link-local, where cloud servers hand out credentials", false, false},
		"::ffff:169.254.169.254": {"link-local, where cloud servers hand out credentials", false, false},
		"fe80::1":                {"link-local", false, false},
		"224.0.0.1":              {"multicast", false, false},
		"ff02::1":                {"multicast", false, false},
		"0.0.0.0":                {"no address of a machine", false, false},
		"0.1.2.3":                {"no address of a machine", false, false},
		"::":                     {"no address of a machine", false, false},
		"255.255.255.255":        {"reserved or broadcast", false, false},
		"240.0.0.1":              {"reserved or broadcast", false, false},
	} {
		a := netip.MustParseAddr(address)
		if got := Class(a); got != want.class {
			t.Errorf("%s is %q, want %q", address, got, want.class)
		}
		to := netip.AddrPortFrom(a, 22)
		if got := Standard().Allows(tenant, to); got != want.standard {
			t.Errorf("%s by the standard rules: %v, want %v", address, got, want.standard)
		}
		if got := widest.Allows(tenant, to); got != want.widest {
			t.Errorf("%s by the widest rules: %v, want %v", address, got, want.widest)
		}
	}
	// A zone names one of this machine's network cards.
	if widest.Allows(tenant, netip.AddrPortFrom(netip.MustParseAddr("fd00::1%lo0"), 22)) || widest.Allows(tenant, netip.AddrPortFrom(netip.MustParseAddr("8.8.8.8"), 0)) || widest.Allows(tenant, netip.AddrPort{}) {
		t.Error("an address with a zone, without a port or without anything")
	}
}

func TestARuleAllowsItsNetworkPortsAndTenantsAndNothingElse(t *testing.T) {
	r := rules(t,
		Rule{Network: "10.20.0.0/16", Ports: []string{"22", "8000-8100"}},
		Rule{Network: "10.30.0.7", Tenants: []string{tenant}},
		Rule{Network: "fd12::/16", Ports: []string{"443"}},
		Rule{Network: Public, Ports: []string{"443"}})
	for to, want := range map[string]bool{
		"10.20.3.4:22": true, "10.20.3.4:23": false, "10.20.3.4:7999": false, "10.20.3.4:8000": true, "10.20.3.4:8100": true, "10.20.3.4:8101": false,
		"10.21.0.1:22": false, "10.30.0.7:9": true, "10.30.0.8:9": false,
		"[fd12::9]:443": true, "[fd13::9]:443": false, "[fd12::9]:22": false,
		"8.8.8.8:443": true, "8.8.8.8:22": false, "127.0.0.1:443": false,
		"[::ffff:10.20.3.4]:22": true,
	} {
		if got := r.Allows(tenant, netip.MustParseAddrPort(to)); got != want {
			t.Errorf("%s: %v, want %v", to, got, want)
		}
	}
	if r.Allows(other, netip.MustParseAddrPort("10.30.0.7:9")) || !r.Allows(other, netip.MustParseAddrPort("10.20.3.4:22")) {
		t.Error("a rule for one tenant, a rule for all")
	}
	if rules(t).Allows(tenant, netip.MustParseAddrPort("8.8.8.8:443")) {
		t.Error("an empty list allowed something")
	}
}

func TestMalformedRulesAreRefusedInWords(t *testing.T) {
	many := make([]Rule, 201)
	for i := range many {
		many[i] = Rule{Network: Public}
	}
	for name, list := range map[string][]Rule{
		"no network":            {{}},
		"a name":                {{Network: "sftp.partner.example"}},
		"bits behind a prefix":  {{Network: "10.20.3.4/16"}},
		"a long address":        {{Network: "fd12:0::1"}},
		"a mapped address":      {{Network: "::ffff:10.0.0.1"}},
		"a mapped network":      {{Network: "::ffff:10.0.0.0/104"}},
		"a zone":                {{Network: "fd12::1%en0"}},
		"cloud credentials":     {{Network: "169.254.169.254"}},
		"part of link-local":    {{Network: "169.254.169.0/24"}},
		"multicast":             {{Network: "224.0.0.0/4"}},
		"IPv6 link-local":       {{Network: "fe80::/64"}},
		"port 0":                {{Network: Public, Ports: []string{"0"}}},
		"a large port":          {{Network: Public, Ports: []string{"65536"}}},
		"a port in words":       {{Network: Public, Ports: []string{"ssh"}}},
		"a port with a zero":    {{Network: Public, Ports: []string{"022"}}},
		"a range backwards":     {{Network: Public, Ports: []string{"9-8"}}},
		"a range of one":        {{Network: Public, Ports: []string{"8-8"}}},
		"an open range":         {{Network: Public, Ports: []string{"8-"}}},
		"a tenant in capitals":  {{Network: Public, Tenants: []string{"AAAAAAAA-1111-4111-8111-111111111111"}}},
		"a tenant twice":        {{Network: Public, Tenants: []string{tenant, tenant}}},
		"too many rules":        many,
		"too many ports":        {{Network: Public, Ports: slices.Repeat([]string{"22"}, 33)}},
		"the second of a list ": {{Network: Public}, {Network: "?"}},
	} {
		if _, err := New(list); !errors.Is(err, ErrRules) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// Written with bits behind the prefix, the error shows the network.
	if _, err := New([]Rule{{Network: "10.20.3.4/16"}}); err == nil || !strings.Contains(err.Error(), "rule 1") || !strings.Contains(err.Error(), `"10.20.0.0/16"`) {
		t.Error("the error does not help:", err)
	}
	good := `{"schema":"freightctl-networks/v1","allow":[{"network":"public","ports":["22","443"]},{"network":"10.20.0.0/16","tenants":["` + tenant + `"]}]}`
	if list, err := Decode([]byte(good)); err != nil || len(list) != 2 || list[1].Tenants[0] != tenant {
		t.Error(list, err)
	}
	for _, bad := range []string{``, `{}`, `[]`, good + good, strings.Replace(good, "/v1", "/v2", 1), strings.Replace(good, `"ports"`, `"port"`, 1), `{"schema":"freightctl-networks/v1"}`, strings.Replace(good, "10.20.0.0/16", "10.20.0.1/16", 1)} {
		if _, err := Decode([]byte(bad)); !errors.Is(err, ErrRules) {
			t.Errorf("%.60s: %v", bad, err)
		}
	}
}

// One list for the three places that read an address: this package, the guard
// in PostgreSQL (internal/store) and the console (web/tests).
func TestAddressesAreWrittenInOneWay(t *testing.T) {
	raw, err := os.ReadFile("../../web/tests/fixtures/server-addresses.json")
	if err != nil {
		t.Fatal(err)
	}
	var list struct{ Valid, Refused []string }
	if err = json.Unmarshal(raw, &list); err != nil || len(list.Valid) < 15 || len(list.Refused) < 30 {
		t.Fatal("the list of addresses", err, len(list.Valid), len(list.Refused))
	}
	for _, good := range list.Valid {
		if !ValidAddress(good) {
			t.Errorf("%q is refused", good)
		}
	}
	for _, bad := range list.Refused {
		if ValidAddress(bad) {
			t.Errorf("%q is accepted", bad)
		}
	}
}

// ask returns a context whose names are answered from a table that a test may
// change, as whoever runs a domain may.
func ask(r *Rules, names map[string][]string) context.Context {
	return context.WithValue(context.Background(), key{}, decision{rules: r, tenant: tenant, lookup: func(_ context.Context, name string) ([]netip.Addr, error) {
		answers, ok := names[name]
		if !ok {
			return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
		}
		out := []netip.Addr{}
		for _, a := range answers {
			out = append(out, netip.MustParseAddr(a))
		}
		return out, nil
	}})
}

func listen(t *testing.T, address string) (net.Listener, string) {
	t.Helper()
	l, err := net.Listen("tcp", address)
	if err != nil {
		t.Skip("no such address on this machine:", err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			fmt.Fprintf(c, "%s", l.Addr())
			c.Close()
		}
	}()
	_, port, _ := net.SplitHostPort(l.Addr().String())
	return l, port
}

// The name decides nothing; the address it leads to at this moment does.
func TestANameIsAllowedByWhereItLeadsNow(t *testing.T) {
	_, port := listen(t, "127.0.0.1:0")
	names := map[string][]string{"sftp.partner.example": {"127.0.0.1"}, "empty.partner.example": {}}
	ctx := ask(rules(t, Rule{Network: Loopback}), names)
	c, err := Dial(ctx, "sftp.partner.example:"+port, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	// Overnight the name leads into the operator's own network.
	names["sftp.partner.example"] = []string{"10.0.0.5"}
	var refused *NotAllowed
	if _, err = Dial(ctx, "sftp.partner.example:"+port, time.Second); !errors.As(err, &refused) || !errors.Is(err, ErrNotAllowed) || refused.Address.Addr().String() != "10.0.0.5" || refused.Class != "a private network" {
		t.Fatal("a name that leads inside:", err)
	}
	names["sftp.partner.example"] = []string{"::ffff:10.0.0.5"}
	if _, err = Dial(ctx, "sftp.partner.example:"+port, time.Second); !errors.Is(err, ErrNotAllowed) {
		t.Fatal("the same address written as IPv6:", err)
	}
	// Of several addresses only the allowed ones are tried.
	names["sftp.partner.example"] = []string{"10.0.0.5", "169.254.169.254", "127.0.0.1"}
	if c, err = Dial(ctx, "sftp.partner.example:"+port, time.Second); err != nil || !strings.HasPrefix(c.RemoteAddr().String(), "127.0.0.1:") {
		t.Fatal("one allowed address among others:", err)
	}
	c.Close()
	for name, want := range map[string]error{"gone.partner.example": ErrName, "empty.partner.example": ErrName} {
		if _, err = Dial(ctx, name+":"+port, time.Second); !errors.Is(err, want) {
			t.Error(name, err)
		}
	}
}

func TestAnAddressThatDoesNotAnswerIsNotARefusalByRule(t *testing.T) {
	l, port := listen(t, "127.0.0.1:0")
	l.Close()
	ctx := ask(rules(t, Rule{Network: Loopback}), map[string][]string{"a.example": {"127.0.0.1"}})
	for _, host := range []string{"127.0.0.1", "a.example"} {
		if _, err := Dial(ctx, host+":"+port, time.Second); !errors.Is(err, ErrUnreachable) || errors.Is(err, ErrNotAllowed) {
			t.Error(host, err)
		}
	}
	stopped, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := Dial(stopped, "127.0.0.1:"+port, time.Second); !errors.Is(err, context.Canceled) {
		t.Error("a stopped attempt:", err)
	}
	if _, err := Dial(ctx, "localhost:"+port, time.Second); !errors.Is(err, ErrUnreachable) {
		t.Error("an address in another form:", err)
	}
}

func TestNothingIsOpenedWithoutADecision(t *testing.T) {
	_, port := listen(t, "127.0.0.1:0")
	for name, ctx := range map[string]context.Context{"no rules asked for": context.Background(), "rules that could not be read": For(context.Background(), nil, tenant)} {
		if _, err := Dial(ctx, "127.0.0.1:"+port, time.Second); !errors.Is(err, ErrNoDecision) {
			t.Error(name, err)
		}
	}
	c, err := Dial(For(context.Background(), Standard(), tenant), "127.0.0.1:"+port, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
}

// A mail relay in the operator's own file may stand anywhere, except where no
// server can.
func TestAServerTheOperatorConfiguredNeedsNoRule(t *testing.T) {
	ctx := Configured(context.Background())
	for _, address := range []string{"127.0.0.1:25", "10.0.0.5:25", "[fd00::1]:25", "8.8.8.8:25"} {
		if err := Check(ctx, address); err != nil {
			t.Error(address, err)
		}
	}
	for _, address := range []string{"169.254.169.254:80", "[fe80::1]:25", "255.255.255.255:25"} {
		if err := Check(ctx, address); !errors.Is(err, ErrNotAllowed) {
			t.Error(address, err)
		}
	}
}

// Check answers like Dial and opens nothing.
func TestCheckOpensNothing(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	_, port, _ := net.SplitHostPort(l.Addr().String())
	ctx := ask(rules(t, Rule{Network: Loopback}), map[string][]string{"here.example": {"127.0.0.1"}, "inside.example": {"10.0.0.5"}})
	for host, want := range map[string]error{"127.0.0.1": nil, "here.example": nil, "inside.example": ErrNotAllowed, "gone.example": ErrName, "10.0.0.5": ErrNotAllowed} {
		if err := Check(ctx, host+":"+port); !errors.Is(err, want) || (want == nil) != (err == nil) {
			t.Error(host, err)
		}
	}
	if err := Check(context.Background(), "127.0.0.1:"+port); !errors.Is(err, ErrNoDecision) {
		t.Error(err)
	}
	_ = l.(*net.TCPListener).SetDeadline(time.Now().Add(100 * time.Millisecond))
	if c, err := l.Accept(); err == nil {
		c.Close()
		t.Error("a check opened a connection")
	}
}

// FTPS opens a second connection for its data: to the same machine, whatever
// the name has come to mean, and only if the rules allow that port too.
func TestAFurtherConnectionGoesToTheSameMachine(t *testing.T) {
	_, control := listen(t, "127.0.0.1:0")
	_, data := listen(t, "127.0.0.1:0")
	names := map[string][]string{"ftps.partner.example": {"127.0.0.1"}}
	ctx := ask(rules(t, Rule{Network: Loopback}), names)
	open, err := Dial(ctx, "ftps.partner.example:"+control, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer open.Close()
	names["ftps.partner.example"] = []string{"10.0.0.5"}
	var number int
	fmt.Sscan(data, &number)
	second, err := Again(ctx, open, number, time.Second)
	if err != nil || second.RemoteAddr().String() != "127.0.0.1:"+data {
		t.Fatal(err)
	}
	second.Close()
	narrow := ask(rules(t, Rule{Network: Loopback, Ports: []string{control}}), names)
	if _, err = Again(narrow, open, number, time.Second); !errors.Is(err, ErrNotAllowed) {
		t.Fatal("a data port outside the rules:", err)
	}
	for _, bad := range []int{0, -1, 65536} {
		if _, err = Again(ctx, open, bad, time.Second); err == nil {
			t.Fatal("port", bad)
		}
	}
}

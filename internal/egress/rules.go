// Package egress decides which addresses this installation may connect to for
// its tenants, and opens those connections.
//
// ELI5: tenants write down whom to send files to, and freightctl does the
// walking. Think of a courier who also has keys to your own offices. Without
// a rule somebody could write "the door of the accounts department" on a
// parcel and learn whether it opens. So the operator says once which streets
// the courier may enter. An address book entry with a name instead of a
// street is looked up first, and what counts is the street it leads to, at
// that very moment: a name that led to a partner yesterday and leads into
// your own building today is refused.
//
// Who is at the door is a different question, answered later by the pinned
// host key or certificate. This package only decides whether to knock.
package egress

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Schema names the form of a rule list.
const Schema = "freightctl-networks/v1"

const (
	// Public is every address reachable over the Internet.
	Public = "public"
	// Loopback is this machine itself.
	Loopback = "loopback"

	maxRules   = 200
	maxPorts   = 32
	maxTenants = 200
)

// ErrRules refuses a malformed rule list; the error says what is wrong.
var ErrRules = errors.New("invalid network rules")

// Rule allows connections to one network.
type Rule struct {
	// Network is an IP network ("10.20.0.0/16"), one address, "public" or
	// "loopback".
	Network string `json:"network"`
	// Ports are single ports or ranges ("22", "8000-8100"). Without any, the
	// rule allows every port.
	Ports []string `json:"ports,omitempty"`
	// Tenants are tenant IDs. Without any, the rule counts for every tenant.
	Tenants []string `json:"tenants,omitempty"`
}

type portRange struct{ from, to uint16 }

type rule struct {
	class   string // Public, Loopback or "" for prefix
	prefix  netip.Prefix
	ports   []portRange
	tenants []string
}

// Rules is a checked list. A connection needs one rule that allows it.
type Rules struct{ list []rule }

var (
	tenantID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	portText = regexp.MustCompile(`^[1-9][0-9]{0,4}$`)
)

// New checks a list. An empty one allows nothing.
func New(list []Rule) (*Rules, error) {
	wrong := func(i int, format string, args ...any) error {
		return fmt.Errorf("%w: rule %d: %s", ErrRules, i+1, fmt.Sprintf(format, args...))
	}
	if len(list) > maxRules {
		return nil, fmt.Errorf("%w: at most %d rules", ErrRules, maxRules)
	}
	r := &Rules{list: make([]rule, 0, len(list))}
	for i, in := range list {
		out := rule{}
		switch in.Network {
		case Public, Loopback:
			out.class = in.Network
		default:
			prefix, err := network(in.Network)
			if err != nil {
				return nil, wrong(i, "%v", err)
			}
			out.prefix = prefix
		}
		if len(in.Ports) > maxPorts || len(in.Tenants) > maxTenants {
			return nil, wrong(i, "at most %d ports and %d tenants", maxPorts, maxTenants)
		}
		for _, text := range in.Ports {
			from, to, isRange := strings.Cut(text, "-")
			if !isRange {
				to = from
			}
			a, b := port(from), port(to)
			if a == 0 || b == 0 || a > b || isRange && a == b {
				return nil, wrong(i, "%q is not a port (22) or a range of ports (8000-8100)", text)
			}
			out.ports = append(out.ports, portRange{a, b})
		}
		for _, tenant := range in.Tenants {
			if !tenantID.MatchString(tenant) || slices.Contains(out.tenants, tenant) {
				return nil, wrong(i, "%q is not a tenant ID in lower case, named once", tenant)
			}
			out.tenants = append(out.tenants, tenant)
		}
		r.list = append(r.list, out)
	}
	return r, nil
}

func port(text string) uint16 {
	if !portText.MatchString(text) {
		return 0
	}
	n, err := strconv.ParseUint(text, 10, 16)
	if err != nil {
		return 0
	}
	return uint16(n)
}

// network reads a network the way it is written on a firewall: with no bits
// set behind the prefix, so that a typing error is noticed.
func network(text string) (netip.Prefix, error) {
	prefix, err := netip.ParsePrefix(text)
	if err != nil {
		address, aerr := netip.ParseAddr(text)
		if aerr != nil || address.Zone() != "" || address.String() != text || address.Is4In6() {
			return netip.Prefix{}, fmt.Errorf(`%q is not a network (10.20.0.0/16), an address, "public" or "loopback"`, text)
		}
		prefix = netip.PrefixFrom(address, address.BitLen())
	} else if prefix.Masked() != prefix || prefix.String() != text || prefix.Addr().Is4In6() {
		return netip.Prefix{}, fmt.Errorf("%q is not written as a network; it would be %q", text, prefix.Masked())
	}
	for _, closed := range neverAllowed {
		if closed.net.Overlaps(prefix) && closed.net.Bits() <= prefix.Bits() {
			return netip.Prefix{}, fmt.Errorf("%q is %s and is never allowed", text, closed.what)
		}
	}
	return prefix, nil
}

// Decode reads a rule list from JSON, strictly: an unknown field may be a
// misspelled limit.
func Decode(data []byte) ([]Rule, error) {
	var file struct {
		Schema string `json:"schema"`
		Allow  []Rule `json:"allow"`
	}
	d := json.NewDecoder(strings.NewReader(string(data)))
	d.DisallowUnknownFields()
	if err := d.Decode(&file); err != nil || d.More() {
		return nil, fmt.Errorf(`%w: want {"schema":%q,"allow":[{"network":"10.20.0.0/16","ports":["22"]}]}`, ErrRules, Schema)
	}
	if file.Schema != Schema || file.Allow == nil {
		return nil, fmt.Errorf("%w: schema must be %q and allow a list", ErrRules, Schema)
	}
	if _, err := New(file.Allow); err != nil {
		return nil, err
	}
	return file.Allow, nil
}

// Standard is what counts until the operator sets rules: the Internet and
// this machine, but no other address inside the operator's own network.
func Standard() *Rules {
	return &Rules{list: []rule{{class: Public}, {class: Loopback}}}
}

type special struct {
	net  netip.Prefix
	what string
}

func specials(pairs ...string) []special {
	out := make([]special, 0, len(pairs)/2)
	for i := 0; i < len(pairs); i += 2 {
		out = append(out, special{netip.MustParsePrefix(pairs[i]), pairs[i+1]})
	}
	return out
}

// neverAllowed are addresses no rule can open: they are no single machine, or
// they are the network's own plumbing. Cloud servers hand out their
// credentials on a link-local address.
var neverAllowed = specials(
	"0.0.0.0/8", "no address of a machine",
	"169.254.0.0/16", "link-local, where cloud servers hand out credentials",
	"224.0.0.0/4", "multicast",
	"240.0.0.0/4", "reserved or broadcast",
	"::/128", "no address of a machine",
	"fe80::/10", "link-local",
	"ff00::/8", "multicast",
)

// inside are addresses that are not reachable over the Internet, or lead
// back into a private network. They need a rule that names the network.
var inside = specials(
	"10.0.0.0/8", "a private network",
	"172.16.0.0/12", "a private network",
	"192.168.0.0/16", "a private network",
	"100.64.0.0/10", "a carrier's shared network",
	"192.0.0.0/24", "reserved for protocols",
	"192.0.2.0/24", "reserved for documentation",
	"198.51.100.0/24", "reserved for documentation",
	"203.0.113.0/24", "reserved for documentation",
	"198.18.0.0/15", "reserved for measurements",
	"192.88.99.0/24", "a retired IPv6 relay",
	"fc00::/7", "a private network",
	"fec0::/10", "a private network",
	"2001:db8::/32", "reserved for documentation",
	"3fff::/20", "reserved for documentation",
	// These carry an IPv4 address inside, which may be a private one.
	"64:ff9b::/96", "a translated IPv4 address",
	"64:ff9b:1::/48", "a translated IPv4 address",
	"2002::/16", "a tunnelled IPv4 address",
	"2001::/32", "a tunnelled IPv4 address",
	"::/96", "an embedded IPv4 address",
	"100::/64", "a network that discards everything",
)

// Class says what kind of address this is: Public, Loopback, or in words why
// it is neither.
func Class(address netip.Addr) string {
	address = address.Unmap().WithZone("")
	if address.IsLoopback() {
		return Loopback
	}
	for _, list := range [][]special{neverAllowed, inside} {
		for _, s := range list {
			if s.net.Contains(address) {
				return s.what
			}
		}
	}
	if !address.IsValid() || !address.IsGlobalUnicast() {
		return "no address of a machine"
	}
	return Public
}

func never(address netip.Addr) bool {
	address = address.Unmap()
	return !address.IsValid() || address.Zone() != "" || slices.ContainsFunc(neverAllowed, func(s special) bool { return s.net.Contains(address) })
}

// Allows says whether a tenant's connection to this address and port may be
// opened.
func (r *Rules) Allows(tenant string, to netip.AddrPort) bool {
	address := to.Addr().Unmap()
	if to.Port() == 0 || never(address) {
		return false
	}
	class := Class(address)
	for _, a := range r.list {
		if a.class != "" && a.class != class || a.class == "" && !a.prefix.Contains(address) {
			continue
		}
		if len(a.tenants) > 0 && !slices.Contains(a.tenants, tenant) {
			continue
		}
		if len(a.ports) == 0 || slices.ContainsFunc(a.ports, func(p portRange) bool { return to.Port() >= p.from && to.Port() <= p.to }) {
			return true
		}
	}
	return false
}

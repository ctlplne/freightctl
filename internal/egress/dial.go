package egress

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// Why a connection was not opened. The rest is an address that did not
// answer: ErrUnreachable.
var (
	// ErrNotAllowed is an address the operator's rules do not allow.
	ErrNotAllowed = errors.New("the network rules of this installation do not allow this address")
	// ErrName is a name that has no address, or none right now.
	ErrName = errors.New("the name of this server could not be looked up")
	// ErrUnreachable is an address that did not take the connection.
	ErrUnreachable = errors.New("the server did not take the connection")
	// ErrNoDecision is a mistake in freightctl: somebody opens a connection
	// for a tenant without having asked for the rules.
	ErrNoDecision = errors.New("a connection was opened without network rules")
)

// NotAllowed is ErrNotAllowed with the address that was refused, which for a
// name is what it led to.
type NotAllowed struct {
	Address netip.AddrPort
	Class   string
}

func (e *NotAllowed) Error() string {
	return fmt.Sprintf("%s: %s is %s", ErrNotAllowed, e.Address, e.Class)
}
func (e *NotAllowed) Unwrap() error { return ErrNotAllowed }

const (
	// lookupLimit bounds one look-up of a name.
	lookupLimit = 5 * time.Second
	// maxAnswers bounds how many addresses of one name are tried.
	maxAnswers = 8
)

type key struct{}

type decision struct {
	rules      *Rules
	configured bool
	tenant     string
	lookup     func(ctx context.Context, name string) ([]netip.Addr, error)
}

func (d decision) allows(to netip.AddrPort) bool {
	if d.configured {
		return !never(to.Addr()) && to.Port() != 0
	}
	return d.rules.Allows(d.tenant, to)
}

// For returns a context in which connections are opened for this tenant
// under these rules.
func For(ctx context.Context, rules *Rules, tenant string) context.Context {
	return context.WithValue(ctx, key{}, decision{rules: rules, tenant: tenant, lookup: lookup})
}

// Configured returns a context for a server that whoever runs this
// installation named in a file on this machine, such as its mail relay. No
// tenant chose it, so the rules for tenants do not ask about it.
func Configured(ctx context.Context) context.Context {
	return context.WithValue(ctx, key{}, decision{configured: true, lookup: lookup})
}

// lookup asks the operating system. The name is absolute: without the final
// dot a resolver would also try it inside the server's own domain.
func lookup(ctx context.Context, name string) ([]netip.Addr, error) {
	ctx, cancel := context.WithTimeout(ctx, lookupLimit)
	defer cancel()
	return net.DefaultResolver.LookupNetIP(ctx, "ip", name+".")
}

// embedded is a retired way to write an IPv4 address as an IPv6 one, and
// programs disagree on its shortest form. Only this machine's ::1 is real.
var embedded = netip.MustParsePrefix("::/96")

// ValidHost says whether host is an IP address in its shortest form, or a DNS
// name in lower case with at least two labels. The last label is no number,
// because programs read "10.1" and "0x7f.1" as addresses.
func ValidHost(host string) bool {
	if address, err := netip.ParseAddr(host); err == nil {
		if address.String() != host || address.Zone() != "" || address.Is4In6() || address.IsUnspecified() || address.IsMulticast() {
			return false
		}
		return !embedded.Contains(address) || address.IsLoopback()
	}
	labels := strings.Split(host, ".")
	if len(host) > 253 || len(labels) < 2 {
		return false
	}
	for _, label := range labels {
		if len(label) < 1 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' || strings.Trim(label, "abcdefghijklmnopqrstuvwxyz0123456789-") != "" {
			return false
		}
	}
	last := labels[len(labels)-1]
	return last[0] >= 'a' && last[0] <= 'z'
}

// ValidAddress says whether address is "host:port" with a valid host and a
// port from 1 to 65535, written in the one way freightctl stores it.
func ValidAddress(address string) bool {
	host, text, err := net.SplitHostPort(address)
	return err == nil && ValidHost(host) && port(text) != 0 && net.JoinHostPort(host, text) == address
}

// Verdict is one address that a destination leads to now.
type Verdict struct {
	Address netip.AddrPort `json:"address"`
	// Class is "public", "loopback" or says in words what the address is.
	Class   string `json:"class"`
	Allowed bool   `json:"allowed"`
}

// Explain lists the addresses that "host:port" leads to now, in the order the
// look-up gave them, and what the rules say about each. It opens nothing.
func Explain(ctx context.Context, address string) ([]Verdict, error) {
	d, ok := ctx.Value(key{}).(decision)
	if !ok || d.rules == nil && !d.configured {
		return nil, ErrNoDecision
	}
	if !ValidAddress(address) {
		return nil, fmt.Errorf("%w: not a host and port", ErrUnreachable)
	}
	host, text, _ := net.SplitHostPort(address)
	number, _ := strconv.ParseUint(text, 10, 16)
	addresses := []netip.Addr{}
	if literal, err := netip.ParseAddr(host); err == nil {
		addresses = append(addresses, literal)
	} else {
		if addresses, err = d.lookup(ctx, host); err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return nil, fmt.Errorf("%w: %w", ErrName, err)
		}
		if len(addresses) == 0 {
			return nil, fmt.Errorf("%w: it has no address", ErrName)
		}
	}
	out := make([]Verdict, 0, len(addresses))
	for _, a := range addresses {
		to := netip.AddrPortFrom(a.Unmap(), uint16(number))
		out = append(out, Verdict{Address: to, Class: Class(a), Allowed: d.allows(to)})
	}
	return out, nil
}

// resolve lists the addresses that a connection to "host:port" may go to now,
// and says why there is none.
func resolve(ctx context.Context, address string) ([]netip.AddrPort, error) {
	verdicts, err := Explain(ctx, address)
	if err != nil {
		return nil, err
	}
	var allowed []netip.AddrPort
	for _, v := range verdicts {
		if v.Allowed && len(allowed) < maxAnswers {
			allowed = append(allowed, v.Address)
		}
	}
	if len(allowed) == 0 {
		return nil, &NotAllowed{Address: verdicts[0].Address, Class: verdicts[0].Class}
	}
	return allowed, nil
}

// Check says whether a connection to "host:port" may be opened now, and opens
// none: nil, or ErrNotAllowed, ErrName or ErrNoDecision.
func Check(ctx context.Context, address string) error {
	_, err := resolve(ctx, address)
	return err
}

// Dial opens a TCP connection to "host:port" for the tenant of the context.
// A name is looked up now, and only addresses the rules allow are tried, in
// the order the look-up gave them. The connection goes to the very address
// that was checked. Without rules in the context nothing is opened.
func Dial(ctx context.Context, address string, timeout time.Duration) (net.Conn, error) {
	allowed, err := resolve(ctx, address)
	if err != nil {
		return nil, err
	}
	for _, to := range allowed {
		var connection net.Conn
		if connection, err = (&net.Dialer{Timeout: timeout, KeepAlive: 15 * time.Second}).DialContext(ctx, "tcp", to.String()); err == nil {
			return connection, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
	}
	return nil, fmt.Errorf("%w: %w", ErrUnreachable, err)
}

// Again opens a further connection to the machine an open one leads to, on
// another port, as FTPS does for its data. The name is not looked up again:
// it might lead to a different machine by now.
func Again(ctx context.Context, open net.Conn, number int, timeout time.Duration) (net.Conn, error) {
	peer, err := netip.ParseAddrPort(open.RemoteAddr().String())
	if err != nil || number < 1 || number > 65535 {
		return nil, ErrUnreachable
	}
	return Dial(ctx, netip.AddrPortFrom(peer.Addr().Unmap(), uint16(number)).String(), timeout)
}

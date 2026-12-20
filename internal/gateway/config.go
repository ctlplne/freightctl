// Package gateway is the perimeter forwarding pair: an edge process in the
// DMZ and a link process inside the private network.
//
// Think of a mail slot in a building's outer wall. The edge is the slot: it
// accepts envelopes on a few labelled openings and hands each one, still
// sealed, to a courier who walked out from inside. The link is that courier:
// it opens connections outward to the edge (so the firewall needs no inbound
// hole), and it alone knows which internal door each label leads to. The edge
// never sees inside the envelope (client TLS and SSH pass through untouched),
// never writes it down (no payload or credential storage), and cannot choose a
// door the link does not already know.
package gateway

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"regexp"
	"slices"
	"strconv"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
)

// ErrConfig reports a configuration the gateway refuses to run with.
var ErrConfig = errors.New("gateway configuration is invalid")

// ErrReloadShape reports a reloaded configuration that changes more than the
// identity and the pins: listeners, routes and limits need a restart.
var ErrReloadShape = errors.New("only the identity and the pinned fingerprints reload; listeners, routes and limits need a restart")

var routeName = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)

// Identity names this process's own certificate and private key files.
type Identity struct {
	Cert string `json:"cert"`
	Key  string `json:"key"`
}

// EdgeRoute is one public opening and its session limit.
type EdgeRoute struct {
	Name        string `json:"name"`
	Listen      string `json:"listen"`
	MaxSessions int    `json:"max_sessions"`
	// Ports > 1 makes the route a run of consecutive ports starting at
	// Listen's port, such as an FTPS server's passive data ports: port k of
	// the run is the route name-k, and the link's route of the same name
	// and size carries it to its own port k.
	Ports int `json:"ports,omitempty"`
	// ProxyProtocol makes the edge write a PROXY protocol version 2 header
	// naming the client's address before the client's first byte, so a
	// server that trusts the link can see who connected (docs/gateway.md).
	ProxyProtocol bool `json:"proxy_protocol,omitempty"`
	// ActiveData lets the link ask the edge to dial back to a client that is
	// connected on this route right now, for an active-mode FTP data
	// connection (PORT/EPRT): only to that client's address, only to ports
	// 1024-65535, and within this route's session limit. Single-port routes
	// only.
	ActiveData bool `json:"active_data,omitempty"`
}

// EdgeConfig configures the perimeter process. It holds file references and
// pins only: no internal address, credential or secret value.
type EdgeConfig struct {
	LinkListen         string      `json:"link_listen"`
	Identity           Identity    `json:"identity"`
	LinkFingerprints   []string    `json:"link_fingerprints"`
	Routes             []EdgeRoute `json:"routes"`
	MaxSessions        int         `json:"max_sessions"`
	MaxIdleLinks       int         `json:"max_idle_links"`
	PairTimeoutSeconds int         `json:"pair_timeout_seconds"`
	IdleTimeoutSeconds int         `json:"idle_timeout_seconds"`
	// HealthListen, when set, serves /readyz and /metrics for the edge's
	// own health (docs/gateway.md). It must be a loopback address: the
	// edge's management view never faces the network it guards.
	HealthListen string `json:"health_listen,omitempty"`
}

// LinkRoute maps a route name to the one internal service it may reach.
type LinkRoute struct {
	Name   string `json:"name"`
	Target string `json:"target"`
	// Ports > 1: a run of consecutive target ports matching the edge's.
	Ports int `json:"ports,omitempty"`
	// ActiveListen, when set, is where the internal server asks for
	// active-mode data connections on this route: the link carries each
	// request to the edge, which dials the client back (docs/gateway.md).
	// It must be an IP literal and port; ActiveFrom names the one to
	// sixteen networks allowed to ask. Single-port routes only.
	ActiveListen string   `json:"active_listen,omitempty"`
	ActiveFrom   []string `json:"active_from,omitempty"`
}

// MaxActiveFrom bounds a route's active_from networks.
const MaxActiveFrom = 16

// activeFrom parses a route's active_from networks, or nil if any is
// malformed or the count is out of range.
func activeFrom(nets []string) []*net.IPNet {
	if len(nets) < 1 || len(nets) > MaxActiveFrom {
		return nil
	}
	out := make([]*net.IPNet, 0, len(nets))
	for _, n := range nets {
		_, parsed, err := net.ParseCIDR(n)
		if err != nil || parsed.String() != n {
			return nil
		}
		out = append(out, parsed)
	}
	return out
}

// MaxRoutePorts bounds one port-range route; MaxListeners bounds every
// port the edge opens for client routes.
const (
	MaxRoutePorts = 64
	MaxListeners  = 128
)

// shift returns address with its port moved up by k, or "" if that leaves
// the port range or the address has no fixed port.
func shift(address string, k int) string {
	host, port, err := net.SplitHostPort(address)
	n, perr := strconv.Atoi(port)
	if err != nil || perr != nil || n < 1 || n+k > 65535 {
		return ""
	}
	return net.JoinHostPort(host, strconv.Itoa(n+k))
}

// portName is the route name of port k of a port-range route.
func portName(name string, k int) string { return name + "-" + strconv.Itoa(k) }

// expandEdge turns each port-range route into one route per port; other
// routes are kept as they are.
func expandEdge(routes []EdgeRoute) []EdgeRoute {
	var out []EdgeRoute
	for _, r := range routes {
		if r.Ports <= 1 {
			out = append(out, r)
			continue
		}
		for k := range r.Ports {
			out = append(out, EdgeRoute{Name: portName(r.Name, k), Listen: shift(r.Listen, k), MaxSessions: r.MaxSessions, ProxyProtocol: r.ProxyProtocol})
		}
	}
	return out
}

// expandLink is expandEdge for the link's targets.
func expandLink(routes []LinkRoute) []LinkRoute {
	var out []LinkRoute
	for _, r := range routes {
		if r.Ports <= 1 {
			out = append(out, r)
			continue
		}
		for k := range r.Ports {
			out = append(out, LinkRoute{Name: portName(r.Name, k), Target: shift(r.Target, k)})
		}
	}
	return out
}

// LinkConfig configures the internal process.
type LinkConfig struct {
	Gateway            string `json:"gateway"`
	GatewayFingerprint string `json:"gateway_fingerprint,omitempty"`
	// GatewayFingerprints pins further gateway identities (with
	// gateway_fingerprint, one to four in all), so a new gateway identity
	// can be trusted before the old one is retired.
	GatewayFingerprints []string    `json:"gateway_fingerprints,omitempty"`
	Identity            Identity    `json:"identity"`
	Routes              []LinkRoute `json:"routes"`
	IdleLinks           int         `json:"idle_links"`
	MaxSessions         int         `json:"max_sessions"`
	IdleTimeoutSeconds  int         `json:"idle_timeout_seconds"`
}

func decode(path string, v any) error {
	f, err := os.Open(path)
	if err != nil {
		return ErrConfig
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, 64<<10+1))
	if err != nil || len(data) > 64<<10 {
		return ErrConfig
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err = d.Decode(v); err != nil || d.More() {
		return ErrConfig
	}
	return nil
}

var hostName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$`)

func address(s string) bool { return hostPort(s, 1) }

// listenAddress also accepts port 0, which asks the operating system for a
// free port (useful for tests and reported in the edge_ready log).
func listenAddress(s string) bool { return hostPort(s, 0) }

func hostPort(s string, low int) bool {
	host, port, err := net.SplitHostPort(s)
	if err != nil || len(s) > 255 {
		return false
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < low || n > 65535 {
		return false
	}
	return host == "" || net.ParseIP(host) != nil || hostName.MatchString(host)
}

func fixedPort(s string) bool {
	_, port, _ := net.SplitHostPort(s)
	return port != "0"
}

func bounded(v *int, def, lo, hi int) bool {
	if *v == 0 {
		*v = def
	}
	return *v >= lo && *v <= hi
}

func identity(i Identity) bool { return i.Cert != "" && i.Key != "" }

// LoadEdgeConfig reads and validates an edge configuration file.
func LoadEdgeConfig(path string) (*EdgeConfig, error) {
	var c EdgeConfig
	if err := decode(path, &c); err != nil {
		return nil, err
	}
	return &c, c.validate()
}

func (c *EdgeConfig) validate() error {
	if !listenAddress(c.LinkListen) || !identity(c.Identity) || len(c.LinkFingerprints) < 1 || len(c.LinkFingerprints) > 4 ||
		len(c.Routes) < 1 || len(c.Routes) > 32 ||
		!bounded(&c.MaxSessions, 256, 1, 4096) || !bounded(&c.MaxIdleLinks, 32, 1, 256) ||
		!bounded(&c.PairTimeoutSeconds, 5, 1, 30) || !bounded(&c.IdleTimeoutSeconds, 300, 10, 3600) {
		return ErrConfig
	}
	for _, p := range c.LinkFingerprints {
		if !secure.ValidGatewayFingerprint(p) {
			return ErrConfig
		}
	}
	names, listens := map[string]bool{}, map[string]bool{c.LinkListen: fixedPort(c.LinkListen)}
	if c.HealthListen != "" {
		host, _, err := net.SplitHostPort(c.HealthListen)
		ip := net.ParseIP(host)
		if err != nil || !listenAddress(c.HealthListen) || ip == nil || !ip.IsLoopback() || listens[c.HealthListen] {
			return ErrConfig
		}
		listens[c.HealthListen] = fixedPort(c.HealthListen)
	}
	for i := range c.Routes {
		r := &c.Routes[i]
		// A port range needs a fixed first port and room for every port.
		if r.Ports < 0 || r.Ports > MaxRoutePorts || r.Ports > 1 && (!fixedPort(r.Listen) || shift(r.Listen, r.Ports-1) == "") {
			return ErrConfig
		}
		if !routeName.MatchString(r.Name) || !listenAddress(r.Listen) || !bounded(&r.MaxSessions, c.MaxSessions, 1, c.MaxSessions) {
			return ErrConfig
		}
		if r.ActiveData && r.Ports > 1 {
			return ErrConfig
		}
	}
	// Every port, named and expanded, is distinct from every other.
	expanded := expandEdge(c.Routes)
	if len(expanded) > MaxListeners {
		return ErrConfig
	}
	for _, r := range expanded {
		if !routeName.MatchString(r.Name) || names[r.Name] || listens[r.Listen] {
			return ErrConfig
		}
		names[r.Name], listens[r.Listen] = true, fixedPort(r.Listen)
	}
	return nil
}

// LoadLinkConfig reads and validates a link configuration file.
func LoadLinkConfig(path string) (*LinkConfig, error) {
	var c LinkConfig
	if err := decode(path, &c); err != nil {
		return nil, err
	}
	return &c, c.validate()
}

// Pins is every pinned gateway identity, gateway_fingerprint first.
func (c *LinkConfig) Pins() []string {
	var pins []string
	if c.GatewayFingerprint != "" {
		pins = append(pins, c.GatewayFingerprint)
	}
	return append(pins, c.GatewayFingerprints...)
}

func (c *LinkConfig) validate() error {
	pins := c.Pins()
	if len(pins) < 1 || len(pins) > 4 {
		return ErrConfig
	}
	for i, p := range pins {
		if !secure.ValidGatewayFingerprint(p) || slices.Contains(pins[:i], p) {
			return ErrConfig
		}
	}
	if !address(c.Gateway) || !identity(c.Identity) ||
		len(c.Routes) < 1 || len(c.Routes) > 32 ||
		!bounded(&c.IdleLinks, 4, 1, 64) || !bounded(&c.MaxSessions, 256, 1, 4096) || !bounded(&c.IdleTimeoutSeconds, 300, 10, 3600) {
		return ErrConfig
	}
	actives := map[string]bool{}
	for _, r := range c.Routes {
		if r.Ports < 0 || r.Ports > MaxRoutePorts || r.Ports > 1 && shift(r.Target, r.Ports-1) == "" || !routeName.MatchString(r.Name) {
			return ErrConfig
		}
		if r.ActiveListen == "" {
			if len(r.ActiveFrom) != 0 {
				return ErrConfig
			}
			continue
		}
		host, _, err := net.SplitHostPort(r.ActiveListen)
		if err != nil || net.ParseIP(host) == nil || !listenAddress(r.ActiveListen) || r.Ports > 1 || activeFrom(r.ActiveFrom) == nil || actives[r.ActiveListen] {
			return ErrConfig
		}
		actives[r.ActiveListen] = true
	}
	seen := map[string]bool{}
	expanded := expandLink(c.Routes)
	if len(expanded) > MaxListeners {
		return ErrConfig
	}
	for _, r := range expanded {
		if !routeName.MatchString(r.Name) || !address(r.Target) || seen[r.Name] {
			return ErrConfig
		}
		if host, _, _ := net.SplitHostPort(r.Target); host == "" {
			return ErrConfig
		}
		seen[r.Name] = true
	}
	return nil
}

func seconds(n int) time.Duration { return time.Duration(n) * time.Second }

// sameEdgeShape reports whether next differs from cfg only in what reloads:
// the identity and the pinned link fingerprints.
func sameEdgeShape(cfg, next *EdgeConfig) bool {
	return cfg.LinkListen == next.LinkListen && cfg.HealthListen == next.HealthListen && slices.Equal(cfg.Routes, next.Routes) && cfg.MaxSessions == next.MaxSessions &&
		cfg.MaxIdleLinks == next.MaxIdleLinks && cfg.PairTimeoutSeconds == next.PairTimeoutSeconds && cfg.IdleTimeoutSeconds == next.IdleTimeoutSeconds
}

// sameLinkShape reports whether next differs from cfg only in what reloads:
// the identity and the pinned gateway fingerprints.
func sameLinkShape(cfg, next *LinkConfig) bool {
	same := func(a, b LinkRoute) bool {
		return a.Name == b.Name && a.Target == b.Target && a.Ports == b.Ports && a.ActiveListen == b.ActiveListen && slices.Equal(a.ActiveFrom, b.ActiveFrom)
	}
	return cfg.Gateway == next.Gateway && slices.EqualFunc(cfg.Routes, next.Routes, same) && cfg.IdleLinks == next.IdleLinks &&
		cfg.MaxSessions == next.MaxSessions && cfg.IdleTimeoutSeconds == next.IdleTimeoutSeconds
}

package gateway

import (
	"bytes"
	"errors"
	"io"
	"net"
	"strconv"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/proxyhdr"
)

// runOfPorts finds n consecutive free loopback ports and returns the first.
// keep holds them open (for targets); otherwise they are released for the
// edge to bind.
func runOfPorts(t *testing.T, n int, keep bool) (int, []net.Listener) {
	t.Helper()
	var b [2]byte
	for attempt := 0; attempt < 200; attempt++ {
		secure.FillRandom(b[:])
		base := 20000 + (int(b[0])<<8|int(b[1]))%40000
		var ls []net.Listener
		for k := 0; k < n; k++ {
			l, err := net.Listen("tcp", "127.0.0.1:"+strconv.Itoa(base+k))
			if err != nil {
				break
			}
			ls = append(ls, l)
		}
		if len(ls) == n {
			if !keep {
				for _, l := range ls {
					l.Close()
				}
				ls = nil
			}
			return base, ls
		}
		for _, l := range ls {
			l.Close()
		}
	}
	t.Fatal("no run of free ports")
	return 0, nil
}

// A port-range route carries each of its ports to the matching target port,
// like a row of numbered letterboxes each emptying into the same-numbered
// pigeonhole inside: a connection to edge port base+k reaches target port
// base'+k and no other. Invalid ranges are refused.
func TestGatewayCarriesAPortRangeRoutePortForPort(t *testing.T) {
	const n = 3
	targetBase, targets := runOfPorts(t, n, true)
	for k, l := range targets {
		t.Cleanup(func() { l.Close() })
		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				go func() {
					defer c.Close()
					c.Write([]byte(strconv.Itoa(k) + ":"))
					io.Copy(c, c)
				}()
			}
		}()
	}
	edgeBase, _ := runOfPorts(t, n, false)
	p := start(t, []EdgeRoute{{Name: "data", Listen: "127.0.0.1:" + strconv.Itoa(edgeBase), Ports: n}},
		[]LinkRoute{{Name: "data", Target: "127.0.0.1:" + strconv.Itoa(targetBase), Ports: n}}, nil)
	p.waitIdle(t, 2)
	if got := len(p.edge.Addresses()); got != 1+n {
		t.Fatalf("the edge opened %d listeners, want %d", got, 1+n)
	}
	for k := 0; k < n; k++ {
		got, err := roundTrip(t, "127.0.0.1:"+strconv.Itoa(edgeBase+k), []byte("hello"))
		if err != nil || string(got) != strconv.Itoa(k)+":hello" {
			t.Fatalf("edge port %d reached %q %v", edgeBase+k, got, err)
		}
	}
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		if p.edge.stats.snapshot(false) != nil && len(p.edge.stats.snapshot(false)) == n {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("each port counts as its own route: %v", p.edge.stats.snapshot(false))
		}
	}

	base := *p.edge.cfg
	for name, routes := range map[string][]EdgeRoute{
		"more than 64 ports":         {{Name: "data", Listen: "127.0.0.1:40000", Ports: MaxRoutePorts + 1}},
		"a range on port 0":          {{Name: "data", Listen: "127.0.0.1:0", Ports: 2}},
		"a range past port 65535":    {{Name: "data", Listen: "127.0.0.1:65534", Ports: 3}},
		"a negative count":           {{Name: "data", Listen: "127.0.0.1:40000", Ports: -1}},
		"a port name already in use": {{Name: "data", Listen: "127.0.0.1:40000", Ports: 3}, {Name: "data-1", Listen: "127.0.0.1:41000"}},
		"an overlapping port":        {{Name: "data", Listen: "127.0.0.1:40000", Ports: 3}, {Name: "other", Listen: "127.0.0.1:40002"}},
	} {
		c := base
		c.Routes = routes
		if err := c.validate(); !errors.Is(err, ErrConfig) {
			t.Errorf("edge %s: %v", name, err)
		}
	}
	for name, routes := range map[string][]LinkRoute{
		"more than 64 ports":      {{Name: "data", Target: "127.0.0.1:40000", Ports: MaxRoutePorts + 1}},
		"a range past port 65535": {{Name: "data", Target: "127.0.0.1:65535", Ports: 2}},
		"a duplicate port name":   {{Name: "data", Target: "127.0.0.1:40000", Ports: 2}, {Name: "data-0", Target: "127.0.0.1:41000"}},
	} {
		c := LinkConfig{Gateway: "127.0.0.1:1", GatewayFingerprint: p.gateway.pin, Identity: Identity{p.link.cert, p.link.key}, Routes: routes}
		if err := c.validate(); !errors.Is(err, ErrConfig) {
			t.Errorf("link %s: %v", name, err)
		}
	}
}

// A route with proxy_protocol hands the target the client's own address
// ahead of the client's bytes; a route without it hands over the bytes
// alone.
func TestGatewayNamesTheClientToTargetsThatAskForIt(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				c.SetDeadline(time.Now().Add(5 * time.Second))
				first := make([]byte, 1)
				if _, err := io.ReadFull(c, first); err != nil {
					return
				}
				if first[0] != 0x0d { // no header: echo what came
					c.Write(append([]byte("plain:"), first...))
					io.Copy(c, c)
					return
				}
				src, _, err := proxyhdr.Read(io.MultiReader(bytes.NewReader(first), c))
				if err != nil {
					c.Write([]byte("bad header"))
					return
				}
				c.Write([]byte("from " + src.String() + ":"))
				io.Copy(c, c)
			}()
		}
	}()
	target := l.Addr().String()
	p := start(t, []EdgeRoute{{Name: "named", ProxyProtocol: true}, {Name: "anonymous"}},
		[]LinkRoute{{Name: "named", Target: target}, {Name: "anonymous", Target: target}}, nil)
	p.waitIdle(t, 2)
	addresses := p.edge.Addresses()
	exchange := func(address string) (string, string) {
		t.Helper()
		c, err := net.DialTimeout("tcp", address, 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(5 * time.Second))
		go func() { c.Write([]byte("hello")); c.(*net.TCPConn).CloseWrite() }()
		got, _ := io.ReadAll(c)
		return string(got), c.LocalAddr().String()
	}
	if got, self := exchange(addresses[1]); got != "from "+self+":hello" {
		t.Fatalf("the named route handed over %q, want the client %s", got, self)
	}
	if got, _ := exchange(addresses[2]); got != "plain:hello" {
		t.Fatalf("the anonymous route handed over %q", got)
	}
}

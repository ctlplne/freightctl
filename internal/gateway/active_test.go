package gateway

import (
	"context"
	"io"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
)

// freeAddress reserves a loopback port and releases it for a listener.
func freeAddress(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

// ask sends one request line and returns the one-byte answer (0 when the
// connection closed without one) and, after replyReady, the open connection.
func ask(t *testing.T, address, line string) (byte, net.Conn) {
	t.Helper()
	c, err := net.DialTimeout("tcp", address, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	c.SetDeadline(time.Now().Add(10 * time.Second))
	io.WriteString(c, line)
	reply := []byte{0}
	if _, err = io.ReadFull(c, reply); err != nil || reply[0] != replyReady {
		c.Close()
		return reply[0], nil
	}
	return reply[0], c
}

// askEdge sends a request straight to the edge on a link connection that
// agreed the dial purpose, as a link would.
func askEdge(t *testing.T, p *pair, line string) byte {
	t.Helper()
	l, err := secure.NewGatewayLink(p.link.cert, p.link.key, []string{p.gateway.pin})
	if err != nil {
		t.Fatal(err)
	}
	c, err := l.DialPurpose(context.Background(), p.edge.Addresses()[0])
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	io.WriteString(c, line)
	reply := []byte{0}
	io.ReadFull(c, reply)
	return reply[0]
}

// The edge dials back for active-mode data like a doorman who returns a call
// only to a guest standing in the lobby right now: only on a route that
// allows it, only to an unprivileged port, and only to the address of a
// client connected on that route at that moment. The link's relay passes
// requests from its own networks only, and the data crosses untouched.
func TestGatewayDialsBackOnlyToAClientConnectedOnTheRouteNow(t *testing.T) {
	target, _ := echoTarget(t)
	relay := freeAddress(t)
	p := start(t, []EdgeRoute{{Name: "ftps", ActiveData: true}, {Name: "plain"}},
		[]LinkRoute{{Name: "ftps", Target: target, ActiveListen: relay, ActiveFrom: []string{"127.0.0.1/32"}}, {Name: "plain", Target: target}}, nil)
	p.waitIdle(t, 2)
	data, err := net.Listen("tcp", "127.0.0.1:0") // the client's active-mode data port
	if err != nil {
		t.Fatal(err)
	}
	defer data.Close()
	_, dataPort, _ := net.SplitHostPort(data.Addr().String())

	// No client is connected on the route yet: nothing is dialed.
	if reply, _ := ask(t, relay, "DIAL 127.0.0.1 "+dataPort+"\n"); reply != replyRefused {
		t.Fatalf("a dial-back with no connected client: %q", reply)
	}
	p.edgeLog.waitFor(t, "dial_refused", "reason", "active_destination")

	// A client connects on the route (its control connection).
	control, err := net.DialTimeout("tcp", p.routes["ftps"], 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	control.SetDeadline(time.Now().Add(10 * time.Second))
	echo := make([]byte, 5)
	if _, err = io.WriteString(control, "hello"); err != nil {
		t.Fatal(err)
	}
	if _, err = io.ReadFull(control, echo); err != nil || string(echo) != "hello" {
		t.Fatal("control session", err)
	}

	// Now the relay's request reaches the client's own port, both ways.
	reply, server := ask(t, relay, "DIAL 127.0.0.1 "+dataPort+"\n")
	if reply != replyReady {
		t.Fatalf("a dial-back to the connected client: %q", reply)
	}
	defer server.Close()
	data.(*net.TCPListener).SetDeadline(time.Now().Add(5 * time.Second))
	client, err := data.Accept()
	if err != nil {
		t.Fatal("the client was not dialed:", err)
	}
	defer client.Close()
	client.SetDeadline(time.Now().Add(10 * time.Second))
	server.Write([]byte("to-client"))
	got := make([]byte, 9)
	if _, err = io.ReadFull(client, got); err != nil || string(got) != "to-client" {
		t.Fatal("server to client", err, string(got))
	}
	client.Write([]byte("to-server"))
	if _, err = io.ReadFull(server, got); err != nil || string(got) != "to-server" {
		t.Fatal("client to server", err, string(got))
	}

	// The edge's own rules hold even for a pinned link that asks directly.
	for line, reason := range map[string]string{
		"DIAL ftps 127.0.0.1 80\n":                "active_port",
		"DIAL plain 127.0.0.1 " + dataPort + "\n": "active_disabled",
		"DIAL ftps 127.0.0.2 " + dataPort + "\n":  "active_destination",
		"DIAL nope 127.0.0.1 " + dataPort + "\n":  "active_disabled",
	} {
		if r := askEdge(t, p, line); r != replyRefused {
			t.Fatalf("%q: %q", strings.TrimSpace(line), r)
		}
		p.edgeLog.waitFor(t, "dial_refused", "reason", reason)
	}
	for _, line := range []string{"DIAL ftps 127.000.0.1 " + dataPort + "\n", "DIAL ftps 127.0.0.1 0" + dataPort + "\n", "OPEN ftps\n"} {
		if r := askEdge(t, p, line); r != 0 {
			t.Fatalf("a malformed request %q was answered %q", strings.TrimSpace(line), r)
		}
	}
	// The relay checks the port before it asks the edge.
	if r, _ := ask(t, relay, "DIAL 127.0.0.1 21\n"); r != replyRefused {
		t.Fatalf("a privileged port through the relay: %q", r)
	}

	// Once the client leaves, its address no longer counts.
	server.Close()
	client.Close()
	control.Close()
	p.edgeLog.waitFor(t, "session_ended", "route", "ftps")
	if r, _ := ask(t, relay, "DIAL 127.0.0.1 "+dataPort+"\n"); r != replyRefused {
		t.Fatalf("a dial-back after the client left: %q", r)
	}
	p.edgeLog.waitFor(t, "active_session_ended", "route", "ftps")
}

// The relay answers only its own networks: anyone else is cut off without a
// byte.
func TestGatewayRelayServesOnlyItsNetworks(t *testing.T) {
	target, _ := echoTarget(t)
	relay := freeAddress(t)
	p := start(t, []EdgeRoute{{Name: "ftps", ActiveData: true}},
		[]LinkRoute{{Name: "ftps", Target: target, ActiveListen: relay, ActiveFrom: []string{"10.0.0.0/8"}}}, nil)
	p.waitIdle(t, 2)
	if r, _ := ask(t, relay, "DIAL 127.0.0.1 40000\n"); r != 0 {
		t.Fatalf("a source outside active_from was answered %q", r)
	}
	p.linkLog.waitFor(t, "active_relay_refused", "reason", "source")
}

func TestGatewayActiveConfigurationIsStrict(t *testing.T) {
	gw, link := newIdentity(t, "edge"), newIdentity(t, "link")
	edge := func(r EdgeRoute) error {
		c := EdgeConfig{LinkListen: "127.0.0.1:0", Identity: Identity{gw.cert, gw.key}, LinkFingerprints: []string{link.pin}, Routes: []EdgeRoute{r}}
		return c.validate()
	}
	if edge(EdgeRoute{Name: "ftps", Listen: "127.0.0.1:0", ActiveData: true}) != nil {
		t.Fatal("a single-port active route was refused")
	}
	if edge(EdgeRoute{Name: "data", Listen: "127.0.0.1:41000", Ports: 2, ActiveData: true}) == nil {
		t.Fatal("an active port-range route was accepted")
	}
	linkWith := func(routes ...LinkRoute) error {
		c := LinkConfig{Gateway: "127.0.0.1:1", GatewayFingerprint: gw.pin, Identity: Identity{link.cert, link.key}, Routes: routes}
		return c.validate()
	}
	ok := LinkRoute{Name: "ftps", Target: "127.0.0.1:21", ActiveListen: "127.0.0.1:2120", ActiveFrom: []string{"127.0.0.1/32", "10.0.0.0/8"}}
	if linkWith(ok) != nil {
		t.Fatal("a valid relay was refused")
	}
	many := make([]string, MaxActiveFrom+1)
	for i := range many {
		many[i] = "10.0." + strconv.Itoa(i) + ".0/24"
	}
	for name, r := range map[string]LinkRoute{
		"hostname listen":     {Name: "ftps", Target: "127.0.0.1:21", ActiveListen: "localhost:2120", ActiveFrom: []string{"127.0.0.1/32"}},
		"no networks":         {Name: "ftps", Target: "127.0.0.1:21", ActiveListen: "127.0.0.1:2120"},
		"networks no listen":  {Name: "ftps", Target: "127.0.0.1:21", ActiveFrom: []string{"127.0.0.1/32"}},
		"non-canonical CIDR":  {Name: "ftps", Target: "127.0.0.1:21", ActiveListen: "127.0.0.1:2120", ActiveFrom: []string{"10.0.0.1/8"}},
		"too many networks":   {Name: "ftps", Target: "127.0.0.1:21", ActiveListen: "127.0.0.1:2120", ActiveFrom: many},
		"port-range relay":    {Name: "ftps", Target: "127.0.0.1:21", Ports: 2, ActiveListen: "127.0.0.1:2120", ActiveFrom: []string{"127.0.0.1/32"}},
		"missing listen port": {Name: "ftps", Target: "127.0.0.1:21", ActiveListen: "127.0.0.1", ActiveFrom: []string{"127.0.0.1/32"}},
	} {
		if linkWith(r) == nil {
			t.Fatal(name, "was accepted")
		}
	}
	twin := ok
	twin.Name = "ftps-two"
	if linkWith(ok, twin) == nil {
		t.Fatal("two routes sharing one active_listen were accepted")
	}
}

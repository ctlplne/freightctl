package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
)

type logBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *logBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *logBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func (l *logBuffer) has(event, key, value string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, line := range strings.Split(l.b.String(), "\n") {
		var m map[string]any
		if json.Unmarshal([]byte(line), &m) == nil && m["event"] == event && (key == "" || m[key] == value) {
			return true
		}
	}
	return false
}

func (l *logBuffer) waitFor(t *testing.T, event, key, value string) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		if l.has(event, key, value) {
			return
		}
	}
	t.Fatalf("no %s %s=%s in log", event, key, value)
}

type identityFiles struct{ cert, key, pin string }

func newIdentity(t *testing.T, name string) identityFiles {
	t.Helper()
	dir := t.TempDir()
	i := identityFiles{cert: filepath.Join(dir, name+".crt"), key: filepath.Join(dir, name+".key")}
	var err error
	if i.pin, err = secure.GenerateGatewayIdentity(i.cert, i.key, name); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(i.key); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatal("identity key is not private", err)
	}
	if again, err := secure.GatewayFingerprint(i.cert); err != nil || again != i.pin {
		t.Fatal("fingerprint differs", err)
	}
	return i
}

// echoTarget is an internal service: it echoes each connection and counts them.
func echoTarget(t *testing.T) (string, *atomic.Int32) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	var n atomic.Int32
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			n.Add(1)
			go func() {
				defer c.Close()
				io.Copy(c, c)
			}()
		}
	}()
	return l.Addr().String(), &n
}

type pair struct {
	edge             *Edge
	edgeLog, linkLog *logBuffer
	routes           map[string]string
	stopLink         context.CancelFunc
	linkDone         chan error
	gateway, link    identityFiles
}

// start runs an edge with the given routes and a link with its own route map.
func start(t *testing.T, edgeRoutes []EdgeRoute, linkRoutes []LinkRoute, tweak func(*EdgeConfig, *LinkConfig)) *pair {
	t.Helper()
	p := &pair{edgeLog: &logBuffer{}, linkLog: &logBuffer{}, routes: map[string]string{}, gateway: newIdentity(t, "edge"), link: newIdentity(t, "link")}
	ec := &EdgeConfig{LinkListen: "127.0.0.1:0", Identity: Identity{p.gateway.cert, p.gateway.key}, LinkFingerprints: []string{p.link.pin}, Routes: edgeRoutes, PairTimeoutSeconds: 2, IdleTimeoutSeconds: 10}
	lc := &LinkConfig{GatewayFingerprint: p.gateway.pin, Identity: Identity{p.link.cert, p.link.key}, Routes: linkRoutes, IdleLinks: 2, IdleTimeoutSeconds: 10}
	if tweak != nil {
		tweak(ec, lc)
	}
	for i := range ec.Routes {
		if ec.Routes[i].Listen == "" {
			ec.Routes[i].Listen = "127.0.0.1:0"
		}
	}
	if err := ec.validate(); err != nil {
		t.Fatal(err)
	}
	var err error
	if p.edge, err = NewEdge(ec, slog.New(slog.NewJSONHandler(p.edgeLog, nil))); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- p.edge.Run(ctx) }()
	t.Cleanup(func() { cancel(); <-done })
	<-p.edge.Ready()
	addresses := p.edge.Addresses()
	for i, r := range ec.Routes {
		p.routes[r.Name] = addresses[i+1]
	}
	lc.Gateway = addresses[0]
	if lc.Identity.Cert != "" {
		p.startLink(t, lc)
	}
	return p
}

func (p *pair) startLink(t *testing.T, lc *LinkConfig) *Link {
	t.Helper()
	if err := lc.validate(); err != nil {
		t.Fatal(err)
	}
	link, err := NewLink(lc, slog.New(slog.NewJSONHandler(p.linkLog, nil)))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	run, done := make(chan error, 1), make(chan error, 1)
	p.stopLink, p.linkDone = cancel, done
	go func() { err := link.Run(ctx); run <- err; done <- err }()
	// Each cleanup waits on its own link's result, never on a later link's.
	t.Cleanup(func() { cancel(); <-run })
	return link
}

func (p *pair) waitIdle(t *testing.T, n int) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		if p.edge.IdleLinks() >= n {
			return
		}
	}
	t.Fatalf("edge holds %d idle links, want %d", p.edge.IdleLinks(), n)
}

// roundTrip sends data, half-closes, and returns everything echoed back.
func roundTrip(t *testing.T, address string, data []byte) ([]byte, error) {
	t.Helper()
	c, err := net.DialTimeout("tcp", address, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	go func() {
		c.Write(data)
		c.(*net.TCPConn).CloseWrite()
	}()
	return io.ReadAll(c)
}

func TestGatewayForwardsOnlyConfiguredRoutesThroughAnOutboundLink(t *testing.T) {
	target, dials := echoTarget(t)
	p := start(t, []EdgeRoute{{Name: "files"}, {Name: "unmapped"}}, []LinkRoute{{Name: "files", Target: target}}, nil)
	p.waitIdle(t, 2)

	// A 1 MiB stream crosses edge and link unchanged, including the
	// client's half-close, so the reply arrives after the request ends.
	payload := bytes.Repeat([]byte("freightctl-gateway "), 1<<16)
	got, err := roundTrip(t, p.routes["files"], payload)
	if err != nil || !bytes.Equal(got, payload) || dials.Load() != 1 {
		t.Fatalf("forwarded %d of %d bytes, %d dials: %v", len(got), len(payload), dials.Load(), err)
	}
	p.edgeLog.waitFor(t, "session_ended", "outcome", "closed")

	// The edge can name a route the link does not know; the link refuses it
	// and dials nothing. The edge has no way to name an address.
	got, _ = roundTrip(t, p.routes["unmapped"], []byte("hello"))
	if len(got) != 0 || dials.Load() != 1 {
		t.Fatal("an unmapped route reached a target")
	}
	p.linkLog.waitFor(t, "route_refused", "reason", "unknown_route")
	p.edgeLog.waitFor(t, "session_refused", "reason", "link_refused_route")

	// Logs carry routes, sizes and outcomes, never payload bytes.
	if strings.Contains(p.edgeLog.String(), "freightctl-gateway") || strings.Contains(p.linkLog.String(), "freightctl-gateway") {
		t.Fatal("payload appeared in a log")
	}
}

func TestGatewayRefusesUnpinnedIdentitiesInBothDirections(t *testing.T) {
	target, dials := echoTarget(t)
	p := start(t, []EdgeRoute{{Name: "files"}}, []LinkRoute{{Name: "files", Target: target}}, func(_ *EdgeConfig, lc *LinkConfig) {
		lc.Identity = Identity{} // started below with an unpinned identity
	})
	stranger := newIdentity(t, "stranger")
	p.startLink(t, &LinkConfig{Gateway: p.edge.Addresses()[0], GatewayFingerprint: p.gateway.pin, Identity: Identity{stranger.cert, stranger.key},
		Routes: []LinkRoute{{Name: "files", Target: target}}, IdleLinks: 1})
	p.edgeLog.waitFor(t, "link_refused", "", "")
	p.stopLink()
	<-p.linkDone
	if p.edge.IdleLinks() != 0 {
		t.Fatal("an unpinned link joined the pool")
	}
	// A link pinned to a different gateway refuses the real one.
	p.startLink(t, &LinkConfig{Gateway: p.edge.Addresses()[0], GatewayFingerprint: stranger.pin, Identity: Identity{p.link.cert, p.link.key},
		Routes: []LinkRoute{{Name: "files", Target: target}}, IdleLinks: 1})
	p.linkLog.waitFor(t, "link_connect_failed", "reason", "identity")
	got, _ := roundTrip(t, p.routes["files"], []byte("hello"))
	if len(got) != 0 || dials.Load() != 0 {
		t.Fatal("traffic crossed without a mutually pinned link")
	}
	p.edgeLog.waitFor(t, "session_refused", "reason", "no_link")
}

func TestGatewayBoundsSessionsAndRecoversWhenTheLinkReturns(t *testing.T) {
	target, _ := echoTarget(t)
	p := start(t, []EdgeRoute{{Name: "files", MaxSessions: 1}}, []LinkRoute{{Name: "files", Target: target}}, nil)
	p.waitIdle(t, 2)
	held, err := net.Dial("tcp", p.routes["files"])
	if err != nil {
		t.Fatal(err)
	}
	if _, err = held.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	one := make([]byte, 1)
	held.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err = io.ReadFull(held, one); err != nil {
		t.Fatal("first session did not open", err)
	}
	if got, _ := roundTrip(t, p.routes["files"], []byte("second")); len(got) != 0 {
		t.Fatal("a second session exceeded the route limit")
	}
	p.edgeLog.waitFor(t, "session_refused", "reason", "capacity_route")

	// Losing the link interrupts the open session; there is no resume.
	p.stopLink()
	<-p.linkDone
	held.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err = held.Read(one); err == nil {
		t.Fatal("session survived the loss of its link")
	}
	held.Close()
	// A link that shuts down closes its TLS cleanly, which the edge cannot
	// tell apart from the internal service ending the session.
	p.edgeLog.waitFor(t, "session_ended", "", "")
	for deadline := time.Now().Add(5 * time.Second); p.edge.IdleLinks() != 0; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("closed links stayed in the edge pool")
		}
	}
	if got, _ := roundTrip(t, p.routes["files"], []byte("no link")); len(got) != 0 {
		t.Fatal("traffic crossed with no link")
	}
	p.edgeLog.waitFor(t, "session_refused", "reason", "no_link")

	// A recycling link replaces its idle connections; the edge drops the
	// closed ones at once and keeps serving.
	link := p.startLink(t, &LinkConfig{Gateway: p.edge.Addresses()[0], GatewayFingerprint: p.gateway.pin, Identity: Identity{p.link.cert, p.link.key},
		Routes: []LinkRoute{{Name: "files", Target: target}}, IdleLinks: 2})
	_ = link
	p.waitIdle(t, 2)
	if got, err := roundTrip(t, p.routes["files"], []byte("back")); err != nil || string(got) != "back" {
		t.Fatal("no recovery after the link returned", err)
	}
}

func TestGatewayIdlePoolDropsRecycledLinks(t *testing.T) {
	target, _ := echoTarget(t)
	p := start(t, []EdgeRoute{{Name: "files"}}, []LinkRoute{{Name: "files", Target: target}}, func(_ *EdgeConfig, lc *LinkConfig) {
		lc.Identity = Identity{}
	})
	link := p.startLinkWithRecycle(t, target, 150*time.Millisecond)
	_ = link
	time.Sleep(time.Second) // several recycle rounds
	if n := p.edge.IdleLinks(); n < 1 || n > 2 {
		t.Fatalf("edge pool holds %d links after recycling, want 1..2", n)
	}
	if got, err := roundTrip(t, p.routes["files"], []byte("fresh")); err != nil || string(got) != "fresh" {
		t.Fatal("a recycled pool did not serve", err)
	}
}

func (p *pair) startLinkWithRecycle(t *testing.T, target string, recycle time.Duration) *Link {
	t.Helper()
	lc := &LinkConfig{Gateway: p.edge.Addresses()[0], GatewayFingerprint: p.gateway.pin, Identity: Identity{p.link.cert, p.link.key},
		Routes: []LinkRoute{{Name: "files", Target: target}}, IdleLinks: 2}
	if err := lc.validate(); err != nil {
		t.Fatal(err)
	}
	link, err := NewLink(lc, slog.New(slog.NewJSONHandler(p.linkLog, nil)))
	if err != nil {
		t.Fatal(err)
	}
	link.IdleRecycle = recycle
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- link.Run(ctx) }()
	t.Cleanup(func() { cancel(); <-done })
	return link
}

func TestGatewayConfigurationIsStrictAndHoldsNoAddressesAtTheEdge(t *testing.T) {
	dir := t.TempDir()
	pin := strings.Repeat("a", 64)
	write := func(v string) string {
		p := filepath.Join(dir, secure.NewID()+".json")
		if err := os.WriteFile(p, []byte(v), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	good := `{"link_listen":"0.0.0.0:9443","identity":{"cert":"c","key":"k"},"link_fingerprints":["` + pin + `"],"routes":[{"name":"sftp","listen":"0.0.0.0:2222"}]}`
	c, err := LoadEdgeConfig(write(good))
	if err != nil || c.MaxSessions != 256 || c.Routes[0].MaxSessions != 256 || c.PairTimeoutSeconds != 5 {
		t.Fatal("defaults", c, err)
	}
	for name, bad := range map[string]string{
		"unknown field (an edge never takes a target)": strings.Replace(good, `"listen":"0.0.0.0:2222"`, `"listen":"0.0.0.0:2222","target":"10.0.0.1:22"`, 1),
		"no pin":             strings.Replace(good, `["`+pin+`"]`, `[]`, 1),
		"bad pin":            strings.Replace(good, pin, "ABC", 1),
		"bad route name":     strings.Replace(good, `"sftp"`, `"SFTP!"`, 1),
		"route on link port": strings.Replace(good, `"0.0.0.0:2222"`, `"0.0.0.0:9443"`, 1),
		"trailing data":      good + `{}`,
		"route over limit":   strings.Replace(good, `"0.0.0.0:2222"}`, `"0.0.0.0:2222","max_sessions":300}`, 1),
	} {
		if _, err := LoadEdgeConfig(write(bad)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	link := `{"gateway":"dmz.example.net:9443","gateway_fingerprint":"` + pin + `","identity":{"cert":"c","key":"k"},"routes":[{"name":"sftp","target":"10.0.0.5:22"}]}`
	if _, err := LoadLinkConfig(write(link)); err != nil {
		t.Fatal(err)
	}
	for name, bad := range map[string]string{
		"target without host": strings.Replace(link, `10.0.0.5:22`, `:22`, 1),
		"duplicate route":     strings.Replace(link, `}]}`, `},{"name":"sftp","target":"10.0.0.6:22"}]}`, 1),
		"no gateway pin":      strings.Replace(link, pin, "", 1),
	} {
		if _, err := LoadLinkConfig(write(bad)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

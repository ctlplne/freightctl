package gateway

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"strconv"
	"sync"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/proxyhdr"
)

// Edge is the perimeter process. It holds only its own link identity, the
// pinned link fingerprints and route names; it stores nothing on disk.
type Edge struct {
	cfg        *EdgeConfig
	tls        *secure.GatewayEdge
	log        *slog.Logger
	idle       *pool
	sessions   chan struct{}
	handshakes chan struct{}
	routes     map[string]chan struct{}
	ready      chan struct{}
	mu         sync.Mutex
	listeners  []net.Listener
	stats      edgeStats
	clients    []EdgeRoute
	// active are the routes that allow dial-out (active_data); connected
	// counts each one's clients by address, so a dial-out request can name
	// only a client that is connected on that route right now.
	active    map[string]bool
	connMu    sync.Mutex
	connected map[string]map[string]int
}

// NewEdge loads the identity and prepares the bounded pools.
func NewEdge(cfg *EdgeConfig, log *slog.Logger) (*Edge, error) {
	t, err := secure.NewGatewayEdge(cfg.Identity.Cert, cfg.Identity.Key, cfg.LinkFingerprints)
	if err != nil {
		return nil, err
	}
	e := &Edge{cfg: cfg, tls: t, log: log, idle: newPool(cfg.MaxIdleLinks), sessions: make(chan struct{}, cfg.MaxSessions),
		handshakes: make(chan struct{}, 16), routes: map[string]chan struct{}{}, ready: make(chan struct{})}
	// A port-range route listens on each of its ports as its own route.
	e.clients = expandEdge(cfg.Routes)
	e.active, e.connected = map[string]bool{}, map[string]map[string]int{}
	for _, r := range e.clients {
		e.routes[r.Name] = make(chan struct{}, r.MaxSessions)
		if r.ActiveData {
			e.active[r.Name], e.connected[r.Name] = true, map[string]int{}
		}
	}
	return e, nil
}

// Reload applies a re-read configuration to every link handshake from now
// on: the edge's own identity and the pinned link fingerprints, like
// changing the lock on the courier's door without closing the mail slot.
// Sessions already running keep going. Waiting links whose identity is no
// longer pinned are closed at once, so a retired link identity serves no
// new session. Anything else (listeners, routes, limits) needs a restart,
// so a configuration that changes it is refused with ErrReloadShape and
// nothing changes.
func (e *Edge) Reload(next *EdgeConfig) error {
	if !sameEdgeShape(e.cfg, next) {
		return ErrReloadShape
	}
	if err := e.tls.Reload(next.Identity.Cert, next.Identity.Key, next.LinkFingerprints); err != nil {
		return err
	}
	dropped := e.idle.prune(e.tls.Pinned)
	e.log.Info("gateway edge reloaded", "event", "edge_reloaded", "link_pins", len(next.LinkFingerprints), "idle_links_dropped", dropped)
	return nil
}

// Ready is closed once every listener is bound.
func (e *Edge) Ready() <-chan struct{} { return e.ready }

// Addresses reports the bound link listener first, then each route in order.
func (e *Edge) Addresses() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]string, len(e.listeners))
	for i, l := range e.listeners {
		out[i] = l.Addr().String()
	}
	return out
}

// Run binds the link listener and every route listener and serves until ctx
// ends. A bind failure stops startup before any listener accepts.
func (e *Edge) Run(ctx context.Context) error {
	var lc net.ListenConfig
	addresses := []string{e.cfg.LinkListen}
	for _, r := range e.clients {
		addresses = append(addresses, r.Listen)
	}
	if e.cfg.HealthListen != "" {
		addresses = append(addresses, e.cfg.HealthListen)
	}
	for _, a := range addresses {
		l, err := lc.Listen(ctx, "tcp", a)
		if err != nil {
			e.closeListeners()
			return err
		}
		e.mu.Lock()
		e.listeners = append(e.listeners, l)
		e.mu.Unlock()
	}
	close(e.ready)
	e.log.Info("gateway edge ready", "event", "edge_ready", "routes", len(e.clients))
	context.AfterFunc(ctx, e.closeListeners)
	var wg sync.WaitGroup
	wg.Add(1 + len(e.clients))
	go func() { defer wg.Done(); e.acceptLinks(ctx, e.listeners[0]) }()
	for i, r := range e.clients {
		go func() { defer wg.Done(); e.acceptClients(ctx, r, e.listeners[i+1]) }()
	}
	if e.cfg.HealthListen != "" {
		wg.Add(1)
		go func() { defer wg.Done(); e.serveHealth(ctx, e.listeners[len(e.listeners)-1]) }()
	}
	wg.Wait()
	e.idle.closeAll()
	return ctx.Err()
}

func (e *Edge) closeListeners() {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, l := range e.listeners {
		l.Close()
	}
}

func (e *Edge) acceptLinks(ctx context.Context, l net.Listener) {
	for {
		raw, err := l.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			time.Sleep(50 * time.Millisecond)
			continue
		}
		select {
		case e.handshakes <- struct{}{}:
		default:
			raw.Close() // Unauthenticated handshakes are bounded.
			continue
		}
		go func() {
			defer func() { <-e.handshakes }()
			hctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			defer cancel()
			c, err := e.tls.Accept(hctx, raw)
			if err != nil {
				e.log.Warn("gateway link refused", "event", "link_refused", "remote", raw.RemoteAddr().String())
				return
			}
			// A link connection that agreed the dial purpose carries one
			// request; its handshake slot also covers reading that request.
			if secure.GatewayDialPurpose(c) {
				e.dialRequest(ctx, c)
				return
			}
			if !e.idle.add(c) {
				e.log.Warn("gateway idle link pool full", "event", "link_pool_full")
			}
		}()
	}
}

func (e *Edge) acceptClients(ctx context.Context, r EdgeRoute, l net.Listener) {
	for {
		client, err := l.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			time.Sleep(50 * time.Millisecond)
			continue
		}
		if !take(e.sessions) {
			e.refuse(client, r.Name, "capacity_gateway")
			continue
		}
		if !take(e.routes[r.Name]) {
			<-e.sessions
			e.refuse(client, r.Name, "capacity_route")
			continue
		}
		go func() {
			release := e.slot(r.Name)
			defer release()
			e.serve(ctx, r, client, release)
		}()
	}
}

// slot returns the function that gives back one session's place on its route
// and on the gateway. Only its first call counts. A session gives its place
// back before it is counted as ended, so the health view never shows one
// session as both ended and crossing, and a slow log never holds a place.
func (e *Edge) slot(route string) func() {
	return sync.OnceFunc(func() { <-e.routes[route]; <-e.sessions })
}

func take(s chan struct{}) bool {
	select {
	case s <- struct{}{}:
		return true
	default:
		return false
	}
}

func (e *Edge) refuse(c net.Conn, route, reason string) {
	e.stats.count(true, route, reason)
	e.log.Warn("gateway session refused", "event", "session_refused", "route", route, "reason", reason, "client", c.RemoteAddr().String())
	c.Close()
}

// pair takes idle link connections until one confirms the route or the pair
// deadline passes. A link that fails to answer is discarded; a link that
// refuses the route ends the attempt, because every link shares one route map.
func (e *Edge) pair(ctx context.Context, route string) (net.Conn, string) {
	deadline := time.Now().Add(seconds(e.cfg.PairTimeoutSeconds))
	for {
		link := e.idle.take(ctx, deadline)
		if link == nil {
			if ctx.Err() != nil {
				return nil, "shutdown"
			}
			return nil, "no_link"
		}
		link.SetDeadline(deadline)
		reply := []byte{0}
		if _, err := io.WriteString(link, "OPEN "+route+"\n"); err == nil {
			_, err = io.ReadFull(link, reply)
			if err == nil && reply[0] == replyReady {
				link.SetDeadline(time.Time{})
				return link, ""
			}
			if err == nil && reply[0] == replyRefused {
				link.Close()
				return nil, "link_refused_route"
			}
		}
		link.Close()
		if !time.Now().Before(deadline) {
			return nil, "no_link"
		}
	}
}

func (e *Edge) serve(ctx context.Context, r EdgeRoute, client net.Conn, release func()) {
	route := r.Name
	began := time.Now()
	if r.ActiveData {
		if a, ok := client.RemoteAddr().(*net.TCPAddr); ok {
			ip := a.IP.String()
			e.connect(route, ip, 1)
			defer e.connect(route, ip, -1)
		}
	}
	link, reason := e.pair(ctx, route)
	if link == nil {
		e.refuse(client, route, reason)
		return
	}
	// The client's address travels first, ahead of any byte the client
	// sends, so the client can never write a header of its own that counts.
	if r.ProxyProtocol {
		src, sok := client.RemoteAddr().(*net.TCPAddr)
		dst, dok := client.LocalAddr().(*net.TCPAddr)
		link.SetWriteDeadline(time.Now().Add(5 * time.Second))
		if !sok || !dok || proxyhdr.Write(link, src, dst) != nil {
			link.Close()
			e.refuse(client, route, "proxy_header")
			return
		}
		link.SetWriteDeadline(time.Time{})
	}
	in, out, err := splice(ctx, client, link, seconds(e.cfg.IdleTimeoutSeconds))
	outcome := "closed"
	if err != nil {
		outcome = "interrupted"
		if errors.Is(err, context.Canceled) {
			outcome = "shutdown"
		}
	}
	release()
	e.stats.count(false, route, outcome)
	e.log.Info("gateway session ended", "event", "session_ended", "route", route, "client", client.RemoteAddr().String(),
		"bytes_from_client", in, "bytes_to_client", out, "duration_ms", time.Since(began).Milliseconds(), "outcome", outcome)
}

// connect adds delta to the count of route's clients at ip.
func (e *Edge) connect(route, ip string, delta int) {
	e.connMu.Lock()
	defer e.connMu.Unlock()
	if n := e.connected[route][ip] + delta; n > 0 {
		e.connected[route][ip] = n
	} else {
		delete(e.connected[route], ip)
	}
}

// isConnected reports whether a client at ip is connected on route now.
func (e *Edge) isConnected(route string, ip net.IP) bool {
	e.connMu.Lock()
	defer e.connMu.Unlock()
	return e.connected[route][ip.String()] > 0
}

// dialRequest reads one "DIAL <route> <ip> <port>" request from the link and
// dials the client back only when every rule holds: the route allows active
// data, the port is unprivileged, the address is a client connected on that
// route right now, and the gateway and route session limits have room. A
// refusal is one byte; nothing is dialed.
func (e *Edge) dialRequest(ctx context.Context, link net.Conn) {
	link.SetDeadline(time.Now().Add(5 * time.Second))
	route, ip, port, err := readDial(link)
	if err != nil {
		link.Close()
		e.log.Warn("gateway dial refused", "event", "dial_refused", "reason", "protocol")
		return
	}
	reason := ""
	switch {
	case !e.active[route]:
		reason = "active_disabled"
	case port < 1024:
		reason = "active_port"
	case !e.isConnected(route, ip):
		reason = "active_destination"
	}
	if reason != "" {
		e.refuseDial(link, route, reason)
		return
	}
	if !take(e.sessions) {
		e.refuseDial(link, route, "capacity_gateway")
		return
	}
	if !take(e.routes[route]) {
		<-e.sessions
		e.refuseDial(link, route, "capacity_route")
		return
	}
	go func() {
		release := e.slot(route)
		defer release()
		e.dialOut(ctx, link, route, ip, port, release)
	}()
}

// dialOut opens the connection to the client and splices it to the link.
func (e *Edge) dialOut(ctx context.Context, link net.Conn, route string, ip net.IP, port int, release func()) {
	began := time.Now()
	d := net.Dialer{Timeout: 5 * time.Second}
	client, err := d.DialContext(ctx, "tcp", net.JoinHostPort(ip.String(), strconv.Itoa(port)))
	if err != nil {
		e.refuseDial(link, route, "client_unreachable")
		return
	}
	link.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err = link.Write([]byte{replyReady}); err != nil {
		link.Close()
		client.Close()
		return
	}
	link.SetDeadline(time.Time{})
	toClient, fromClient, err := splice(ctx, link, client, seconds(e.cfg.IdleTimeoutSeconds))
	outcome := "active_closed"
	if err != nil {
		outcome = "active_interrupted"
		if errors.Is(err, context.Canceled) {
			outcome = "active_shutdown"
		}
	}
	release()
	e.stats.count(false, route, outcome)
	e.log.Info("gateway active session ended", "event", "active_session_ended", "route", route, "client", client.RemoteAddr().String(),
		"bytes_from_client", fromClient, "bytes_to_client", toClient, "duration_ms", time.Since(began).Milliseconds(), "outcome", outcome)
}

// refuseDial answers a dial request with one refusal byte. Only configured
// routes are counted, so metric labels stay a closed vocabulary.
func (e *Edge) refuseDial(link net.Conn, route, reason string) {
	link.SetWriteDeadline(time.Now().Add(5 * time.Second))
	link.Write([]byte{replyRefused})
	link.Close()
	if _, known := e.routes[route]; known {
		e.stats.count(true, route, reason)
	} else {
		route = ""
	}
	e.log.Warn("gateway dial refused", "event", "dial_refused", "route", route, "reason", reason)
}

// IdleLinks reports how many authenticated link connections are waiting.
func (e *Edge) IdleLinks() int { return e.idle.len() }

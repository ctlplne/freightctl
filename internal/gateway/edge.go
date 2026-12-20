package gateway

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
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
	for _, r := range e.clients {
		e.routes[r.Name] = make(chan struct{}, r.MaxSessions)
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
			defer func() { <-e.routes[r.Name]; <-e.sessions }()
			e.serve(ctx, r, client)
		}()
	}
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

func (e *Edge) serve(ctx context.Context, r EdgeRoute, client net.Conn) {
	route := r.Name
	began := time.Now()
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
	e.stats.count(false, route, outcome)
	e.log.Info("gateway session ended", "event", "session_ended", "route", route, "client", client.RemoteAddr().String(),
		"bytes_from_client", in, "bytes_to_client", out, "duration_ms", time.Since(began).Milliseconds(), "outcome", outcome)
}

// IdleLinks reports how many authenticated link connections are waiting.
func (e *Edge) IdleLinks() int { return e.idle.len() }

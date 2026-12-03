package gateway

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"os"
	"sync"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
)

// Link is the internal process. It keeps a few idle connections open to the
// edge and, for each session the edge requests by route name, dials only the
// target configured for that name.
type Link struct {
	cfg      *LinkConfig
	tls      *secure.GatewayLink
	log      *slog.Logger
	targets  map[string]string
	sessions chan struct{}
	// IdleRecycle closes an unused link connection so the edge's pool never
	// holds connections a middlebox has silently dropped. Zero means five minutes.
	IdleRecycle time.Duration
}

// NewLink loads the identity and the route map.
func NewLink(cfg *LinkConfig, log *slog.Logger) (*Link, error) {
	t, err := secure.NewGatewayLink(cfg.Identity.Cert, cfg.Identity.Key, cfg.GatewayFingerprint)
	if err != nil {
		return nil, err
	}
	l := &Link{cfg: cfg, tls: t, log: log, targets: map[string]string{}, sessions: make(chan struct{}, cfg.MaxSessions)}
	for _, r := range cfg.Routes {
		l.targets[r.Name] = r.Target
	}
	return l, nil
}

// Run keeps IdleLinks connections waiting at the edge until ctx ends. Each
// slot redials after use, after recycling, and after failure with backoff
// from one to thirty seconds. A pinned-identity failure is logged as such.
func (l *Link) Run(ctx context.Context) error {
	recycle := l.IdleRecycle
	if recycle == 0 {
		recycle = 5 * time.Minute
	}
	var wg sync.WaitGroup
	for range l.cfg.IdleLinks {
		wg.Add(1)
		go func() {
			defer wg.Done()
			backoff := time.Second
			for ctx.Err() == nil {
				c, err := l.tls.Dial(ctx, l.cfg.Gateway)
				if err != nil {
					reason := "unreachable"
					if errors.Is(err, secure.ErrGatewayIdentity) {
						reason = "identity"
					}
					l.log.Warn("gateway link connect failed", "event", "link_connect_failed", "reason", reason)
					select {
					case <-time.After(backoff):
					case <-ctx.Done():
					}
					backoff = min(2*backoff, 30*time.Second)
					continue
				}
				stop := context.AfterFunc(ctx, func() { c.Close() })
				c.SetReadDeadline(time.Now().Add(recycle))
				route, err := readHeader(c)
				stop()
				if err != nil {
					c.Close()
					if errors.Is(err, os.ErrDeadlineExceeded) || ctx.Err() != nil {
						continue // Recycled while idle: redial at once.
					}
					// The edge closed or refused this link (for example, it does
					// not pin this identity). Back off rather than redial in a loop.
					l.log.Warn("gateway link dropped by edge", "event", "link_dropped")
					select {
					case <-time.After(backoff):
					case <-ctx.Done():
					}
					backoff = min(2*backoff, 30*time.Second)
					continue
				}
				backoff = time.Second // Only a link the edge used resets the backoff.
				c.SetReadDeadline(time.Time{})
				wg.Add(1)
				go func() { defer wg.Done(); l.serve(ctx, route, c) }()
			}
		}()
	}
	wg.Wait()
	return ctx.Err()
}

func (l *Link) serve(ctx context.Context, route string, edge net.Conn) {
	target, known := l.targets[route]
	if !known {
		edge.Write([]byte{replyRefused})
		edge.Close()
		l.log.Warn("gateway route refused", "event", "route_refused", "route", route, "reason", "unknown_route")
		return
	}
	if !take(l.sessions) {
		edge.Write([]byte{replyRefused})
		edge.Close()
		l.log.Warn("gateway route refused", "event", "route_refused", "route", route, "reason", "capacity_link")
		return
	}
	defer func() { <-l.sessions }()
	var d net.Dialer
	dctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	internal, err := d.DialContext(dctx, "tcp", target)
	cancel()
	if err != nil {
		edge.Write([]byte{replyRefused})
		edge.Close()
		l.log.Warn("gateway route refused", "event", "route_refused", "route", route, "reason", "target_unreachable")
		return
	}
	edge.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if _, err = edge.Write([]byte{replyReady}); err != nil {
		edge.Close()
		internal.Close()
		return
	}
	edge.SetWriteDeadline(time.Time{})
	began := time.Now()
	in, out, err := splice(ctx, edge, internal, seconds(l.cfg.IdleTimeoutSeconds))
	outcome := "closed"
	if err != nil {
		outcome = "interrupted"
	}
	l.log.Info("gateway link session ended", "event", "link_session_ended", "route", route, "bytes_from_edge", in, "bytes_to_edge", out,
		"duration_ms", time.Since(began).Milliseconds(), "outcome", outcome)
}

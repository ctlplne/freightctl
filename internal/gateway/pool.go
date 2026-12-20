package gateway

import (
	"context"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// pool holds idle, authenticated link connections at the edge. Each one has a
// watcher blocked on a one-byte read: the link sends nothing before the edge
// asks, so any read result means the link closed or broke the protocol, and
// the watcher removes it at once. Taking a connection stops its watcher by
// moving the read deadline into the past.
type pool struct {
	mu     sync.Mutex
	items  []*pooled
	max    int
	notify chan struct{}
}

type pooled struct {
	c     net.Conn
	taken atomic.Bool
	dead  atomic.Bool
	done  chan struct{}
}

func newPool(max int) *pool { return &pool{max: max, notify: make(chan struct{}, 1)} }

func (p *pool) add(c net.Conn) bool {
	p.mu.Lock()
	if len(p.items) >= p.max {
		p.mu.Unlock()
		c.Close()
		return false
	}
	item := &pooled{c: c, done: make(chan struct{})}
	p.items = append(p.items, item)
	p.mu.Unlock()
	select {
	case p.notify <- struct{}{}:
	default:
	}
	go func() {
		defer close(item.done)
		_, _ = c.Read(make([]byte, 1))
		if item.taken.Load() {
			return
		}
		item.dead.Store(true)
		p.remove(item)
		c.Close()
	}()
	return true
}

func (p *pool) remove(item *pooled) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for i, x := range p.items {
		if x == item {
			p.items = append(p.items[:i], p.items[i+1:]...)
			return
		}
	}
}

func (p *pool) len() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.items)
}

// take returns a live idle connection, waiting until deadline for one.
func (p *pool) take(ctx context.Context, deadline time.Time) net.Conn {
	timer := time.NewTimer(time.Until(deadline))
	defer timer.Stop()
	for {
		p.mu.Lock()
		if len(p.items) > 0 {
			item := p.items[0]
			p.items = p.items[1:]
			p.mu.Unlock()
			item.taken.Store(true)
			item.c.SetReadDeadline(time.Now())
			<-item.done
			if item.dead.Load() {
				continue
			}
			item.c.SetReadDeadline(time.Time{})
			return item.c
		}
		p.mu.Unlock()
		select {
		case <-p.notify:
		case <-timer.C:
			return nil
		case <-ctx.Done():
			return nil
		}
	}
}

// prune closes every idle connection keep refuses (for example one whose
// link identity is no longer pinned) and reports how many it closed. They
// leave the pool before they are closed, so a session can never be handed
// one; each watcher then finds its connection closed, as for any link.
func (p *pool) prune(keep func(net.Conn) bool) int {
	p.mu.Lock()
	var kept, drop []*pooled
	for _, item := range p.items {
		if keep(item.c) {
			kept = append(kept, item)
		} else {
			drop = append(drop, item)
		}
	}
	p.items = kept
	p.mu.Unlock()
	for _, item := range drop {
		item.c.Close()
	}
	return len(drop)
}

func (p *pool) closeAll() {
	p.mu.Lock()
	items := p.items
	p.items = nil
	p.mu.Unlock()
	for _, item := range items {
		item.taken.Store(true)
		item.c.Close()
	}
}

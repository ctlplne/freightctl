package gateway

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"slices"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
)

// Identities rotate while sessions run, in the documented order: the edge
// pins the new link identity beside the old; the link presents its new
// identity and pins the new gateway identity beside the old; the edge
// presents its new identity and retires the old link pin; the link retires
// the old gateway pin. A session opened before the rotation keeps echoing
// through every step, new sessions work after each, the retired link
// identity is then refused, and a reload that would change a route is
// refused and changes nothing.
func TestGatewayIdentitiesRotateWithoutDroppingRunningSessions(t *testing.T) {
	target, _ := echoTarget(t)
	routes := []LinkRoute{{Name: "echo", Target: target}}
	// The pair's own link is not started: this test drives its own.
	p := start(t, []EdgeRoute{{Name: "echo"}}, routes, func(_ *EdgeConfig, lc *LinkConfig) { lc.Identity = Identity{} })
	lc := &LinkConfig{Gateway: p.edge.Addresses()[0], GatewayFingerprint: p.gateway.pin, Identity: Identity{p.link.cert, p.link.key}, Routes: routes, IdleLinks: 2, IdleTimeoutSeconds: 30}
	link := p.startLink(t, lc)
	p.waitIdle(t, 2)

	long, err := net.DialTimeout("tcp", p.routes["echo"], 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer long.Close()
	echo := func(step string) {
		t.Helper()
		long.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := long.Write([]byte(step)); err != nil {
			t.Fatalf("the running session broke %s: %v", step, err)
		}
		got := make([]byte, len(step))
		if _, err := io.ReadFull(long, got); err != nil || string(got) != step {
			t.Fatalf("the running session broke %s: %q %v", step, got, err)
		}
	}
	fresh := func(step string) {
		t.Helper()
		p.waitIdle(t, 1)
		data := []byte("a new session " + step)
		if got, err := roundTrip(t, p.routes["echo"], data); err != nil || !bytes.Equal(got, data) {
			t.Fatalf("a new session %s: %q %v", step, got, err)
		}
	}
	echo("before the rotation")

	newLink, newEdge := newIdentity(t, "link-2"), newIdentity(t, "edge-2")
	edgeNext := *p.edge.cfg
	edgeNext.LinkFingerprints = []string{p.link.pin, newLink.pin}
	if err = p.edge.Reload(&edgeNext); err != nil {
		t.Fatal("the edge pins both link identities", err)
	}
	echo("after the edge pins both link identities")
	fresh("after the edge pins both link identities")

	linkNext := *lc
	linkNext.Identity = Identity{newLink.cert, newLink.key}
	linkNext.GatewayFingerprint, linkNext.GatewayFingerprints = "", []string{p.gateway.pin, newEdge.pin}
	if err = link.Reload(&linkNext); err != nil {
		t.Fatal("the link switches identity", err)
	}
	p.linkLog.waitFor(t, "link_reloaded", "event", "link_reloaded")
	echo("after the link switches identity")
	fresh("after the link switches identity")

	edgeLast := edgeNext
	edgeLast.Identity = Identity{newEdge.cert, newEdge.key}
	edgeLast.LinkFingerprints = []string{newLink.pin}
	if err = p.edge.Reload(&edgeLast); err != nil {
		t.Fatal("the edge switches identity", err)
	}
	echo("after the edge switches identity")
	fresh("after the edge switches identity")

	linkLast := linkNext
	linkLast.GatewayFingerprints = []string{newEdge.pin}
	if err = link.Reload(&linkLast); err != nil {
		t.Fatal("the link retires the old gateway pin", err)
	}
	echo("after the rotation")
	fresh("after the rotation")

	// The retired link identity can no longer join, while the new one can.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	retired, err := secure.NewGatewayLink(p.link.cert, p.link.key, []string{newEdge.pin})
	if err != nil {
		t.Fatal(err)
	}
	if c, err := retired.Dial(ctx, lc.Gateway); err == nil {
		// TLS 1.3 reports a refused client certificate on first use. A link
		// the edge took would just wait for a session, so a read that times
		// out means it joined.
		c.SetReadDeadline(time.Now().Add(2 * time.Second))
		_, err = c.Read(make([]byte, 1))
		c.Close()
		if err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatal("the retired link identity joined the edge", err)
		}
	}
	current, err := secure.NewGatewayLink(newLink.cert, newLink.key, []string{newEdge.pin})
	if err != nil {
		t.Fatal(err)
	}
	c, err := current.Dial(ctx, lc.Gateway)
	if err != nil {
		t.Fatal("the new link identity cannot join", err)
	}
	c.Close()

	// A reload that would change a route needs a restart: refused, nothing
	// changes, and the running session goes on.
	changed := edgeLast
	changed.Routes = append(slices.Clone(changed.Routes), EdgeRoute{Name: "other", Listen: "127.0.0.1:0", MaxSessions: 1})
	if err = p.edge.Reload(&changed); !errors.Is(err, ErrReloadShape) {
		t.Fatal("a reload changing routes", err)
	}
	moved := linkLast
	moved.Gateway = "127.0.0.1:1"
	if err = link.Reload(&moved); !errors.Is(err, ErrReloadShape) {
		t.Fatal("a reload changing the gateway address", err)
	}
	echo("after the refused reloads")
	fresh("after the refused reloads")
}

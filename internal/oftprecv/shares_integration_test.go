//go:build integration

package oftprecv_test

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/admission/admissiontest"
	"github.com/ctlplne/freightctl/internal/oftp"
	"github.com/ctlplne/freightctl/internal/oftprecv"
)

// Callers who connect and say nothing cost only their own address's share,
// and only for as long as signing in may take. Meanwhile a partner calling
// from elsewhere delivers a file. A partner that has signed in may pause for
// longer than that, and so may more slow partners than the old limit of two.
func TestSilentOFTP2CallersTakeOnlyTheirShare(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	fx := newFixture(t, ctx, 1<<20)
	cfg := fx.cfg
	cfg.MaxConcurrent = 16
	srv, err := oftprecv.New(ctx, fx.service, fx.writerScope, cfg)
	if err != nil {
		t.Fatal(err)
	}
	srv.SignIn = 2 * time.Second
	listener := admissiontest.Listen(t)
	served := make(chan error, 1)
	go func() { served <- srv.Serve(ctx, listener) }()

	call := func(at net.Listener) *initiator {
		t.Helper()
		c := admissiontest.Dial(t, at)
		done := make(chan error, 1)
		done <- nil // release waits for a session it runs itself
		return &initiator{t: t, conn: c, r: bufio.NewReader(c), done: done}
	}
	greeted := func(p *initiator) error {
		_ = p.conn.SetReadDeadline(time.Now().Add(10 * time.Second))
		b, err := oftp.ReadBuffer(p.r, oftp.MaxExchangeBuffer)
		if err != nil {
			return err
		}
		return oftp.ParseSSRM(b)
	}
	const share = 16 / 4
	var silent []*initiator
	for range share {
		p := call(listener.First)
		if err := greeted(p); err != nil {
			t.Fatal("an address was refused its share:", err)
		}
		silent = append(silent, p)
	}
	if err := greeted(call(listener.First)); err == nil {
		t.Fatal("one address holds more than its share of calls")
	}

	var partners []*initiator
	for range 3 {
		p := call(listener.Second)
		if err := greeted(p); err != nil {
			t.Fatal("a partner calling from elsewhere was refused:", err)
		}
		p.login(password)
		partners = append(partners, p)
	}
	for _, p := range silent {
		_ = p.conn.SetReadDeadline(time.Now().Add(10 * time.Second))
		if _, err := io.ReadAll(p.r); err != nil {
			var timeout net.Error
			if errors.As(err, &timeout) && timeout.Timeout() {
				t.Fatal("a caller who said nothing was kept")
			}
		}
	}
	// Signed in long before, and quiet since: still there.
	for i, p := range partners {
		content := []byte("settlement of partner call " + string(rune('A'+i)))
		if answer := p.transmit(virtualFile("SETTLEMENT", "090000000"+string(rune('0'+i)), false, 0, len(content)), content, int64(len(content))); answer[0] != oftp.CmdEFPA {
			t.Fatalf("a partner that paused after signing in: %q", answer)
		}
	}
	if n := fx.count(t, "oftp_inbound_files"); n != len(partners) {
		t.Fatalf("%d files recorded, want %d", n, len(partners))
	}
	p := call(listener.First)
	if err := greeted(p); err != nil {
		t.Fatal("the first address is still refused after its silent callers have gone:", err)
	}
	cancel()
	if err := <-served; err != nil {
		t.Fatal(err)
	}
}

package oidc

import (
	"errors"
	"net"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/admission"
)

// An identity provider that takes the connection and then says nothing keeps
// only the person signing in waiting: somebody else has the turn meanwhile.
func TestWaitingForTheProviderLeavesTheTurn(t *testing.T) {
	silent, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	asked := make(chan net.Conn, 1)
	go func() {
		if c, err := silent.Accept(); err == nil {
			asked <- c
		}
	}()
	turns := admission.NewPool(1)
	work := admission.NewTurn(turns)
	ctx := admission.With(t.Context(), work)
	if !work.Take(ctx, time.Second) {
		t.Fatal("no turn")
	}
	p, err := newProvider("https://"+silent.Addr().String(), "")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := p.metadata(ctx)
		done <- err
	}()
	provider := <-asked
	if len(turns) != 0 {
		t.Fatal("the turn is kept while the provider is silent")
	}
	provider.Close()
	if err := <-done; !errors.Is(err, ErrProvider) || len(turns) != 1 {
		t.Fatal("after the provider hung up:", err, len(turns))
	}
}

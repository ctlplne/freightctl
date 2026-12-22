package radius

import (
	"errors"
	"net"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/admission"
)

// A RADIUS server that takes the request and then says nothing keeps only the
// person signing in waiting: somebody else has the turn meanwhile.
func TestWaitingForTheServerLeavesTheTurn(t *testing.T) {
	ours, theirs := net.Pipe()
	defer theirs.Close()
	turns := admission.NewPool(1)
	work := admission.NewTurn(turns)
	ctx := admission.With(t.Context(), work)
	if !work.Take(ctx, time.Second) {
		t.Fatal("no turn")
	}
	a := &Authenticator{cfg: &Config{Address: "127.0.0.1:1", ServerName: "radius.example", NASIdentifier: "freightctl"},
		slots: make(chan struct{}, 4), idle: make(chan net.Conn, 4), failures: map[string]*failures{}, challenges: map[string]*pending{}, now: time.Now}
	a.idle <- ours // an earlier sign-in's connection
	done := make(chan error, 1)
	go func() {
		_, err := a.SignIn(ctx, "ana", []byte("correct horse"), "attempt")
		done <- err
	}()
	if _, err := theirs.Read(make([]byte, 4096)); err != nil {
		t.Fatal("no request arrived:", err)
	}
	if len(turns) != 0 {
		t.Fatal("the turn is kept while the server is silent")
	}
	theirs.Close()
	if err := <-done; !errors.Is(err, ErrServer) || len(turns) != 1 {
		t.Fatal("after the server hung up:", err, len(turns))
	}
}

package ldap

import (
	"errors"
	"net"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/admission"
	secure "github.com/ctlplne/freightctl/internal/crypto"
)

// A directory that takes the connection and then says nothing keeps only the
// person signing in waiting: somebody else has the turn meanwhile.
func TestWaitingForTheDirectoryLeavesTheTurn(t *testing.T) {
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
	a := &Authenticator{cfg: &Config{URL: "ldaps://" + silent.Addr().String(), BindDN: "cn=service"}, bindPW: secure.ProtectBytes([]byte("service")),
		slots: make(chan struct{}, 4), failures: map[string]*failures{}, now: time.Now}
	done := make(chan error, 1)
	go func() {
		_, err := a.SignIn(ctx, "ana", []byte("correct horse"), "attempt")
		done <- err
	}()
	directory := <-asked
	if len(turns) != 0 {
		t.Fatal("the turn is kept while the directory is silent")
	}
	directory.Close()
	if err := <-done; !errors.Is(err, ErrDirectory) || len(turns) != 1 {
		t.Fatal("after the directory hung up:", err, len(turns))
	}
}

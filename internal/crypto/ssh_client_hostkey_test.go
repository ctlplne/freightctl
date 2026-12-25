package crypto

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/egress/egresstest"
	"golang.org/x/crypto/ssh"
)

// TestSFTPClientNamesTheHostKeyItWasShown: when a receiver's host key is not
// the pinned one, the refusal names the key it showed, by type and SHA-256
// fingerprint, for the operator to compare with the partner's word. A
// receiver that no longer offers the pinned key's type at all (an RSA pin,
// a server rebuilt with Ed25519 only) is a changed host key too, not a
// network failure; one more handshake reads its key and stops before
// sign-in. No refused receiver ever sees a sign-in attempt, and neither a
// non-SSH listener nor the pinned key is reported as a changed key.
func TestSFTPClientNamesTheHostKeyItWasShown(t *testing.T) {
	dir := t.TempDir()
	_, edKey, _ := ed25519.GenerateKey(rand.Reader)
	_, otherEdKey, _ := ed25519.GenerateKey(rand.Reader)
	rsaKey, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		t.Fatal(err)
	}
	_, clientKey, _ := ed25519.GenerateKey(rand.Reader)
	clientFile, clientPublic := writeHostKey(t, dir, "client", clientKey)
	_, edPublic := writeHostKey(t, dir, "ed", edKey)
	_, otherEdPublic := writeHostKey(t, dir, "other-ed", otherEdKey)
	_, rsaPublic := writeHostKey(t, dir, "rsa", rsaKey)
	named := func(key ssh.PublicKey) string { return key.Type() + " " + ssh.FingerprintSHA256(key) }

	// receiver is an SSH server with one host key that refuses every
	// sign-in and counts connections and sign-in attempts.
	type receiver struct {
		address              string
		connections, signins atomic.Int32
	}
	serve := func(t *testing.T, hostKey any) *receiver {
		t.Helper()
		signer, err := ssh.NewSignerFromKey(hostKey)
		if err != nil {
			t.Fatal(err)
		}
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { listener.Close() })
		r := &receiver{address: listener.Addr().String()}
		config := &ssh.ServerConfig{PublicKeyCallback: func(ssh.ConnMetadata, ssh.PublicKey) (*ssh.Permissions, error) {
			r.signins.Add(1)
			return nil, errors.New("denied")
		}}
		config.AddHostKey(signer)
		go func() {
			for {
				conn, err := listener.Accept()
				if err != nil {
					return
				}
				r.connections.Add(1)
				go func() {
					defer conn.Close()
					_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
					_, _, _, _ = ssh.NewServerConn(conn, config)
				}()
			}
		}()
		return r
	}
	dial := func(address string, pinned ssh.PublicKey) error {
		ctx, cancel := context.WithTimeout(egresstest.Here(context.Background()), 20*time.Second)
		defer cancel()
		stream, err := DialSFTP(ctx, SSHDestination{Address: address, User: "partner", Host: SSHPublic{Wire: pinned.Marshal(), Fingerprint: ssh.FingerprintSHA256(pinned)},
			KeyFile: clientFile, KeyFingerprint: ssh.FingerprintSHA256(clientPublic)})
		if err == nil {
			stream.Close()
		}
		return err
	}
	for _, c := range []struct {
		name        string
		served      any
		pinned      ssh.PublicKey
		shown       ssh.PublicKey
		connections int32
	}{
		{"another Ed25519 key", edKey, otherEdPublic, edPublic, 1},
		{"Ed25519 only, RSA pinned", edKey, rsaPublic, edPublic, 2},
		{"RSA only, Ed25519 pinned", rsaKey, edPublic, rsaPublic, 2},
	} {
		r := serve(t, c.served)
		err := dial(r.address, c.pinned)
		var changed *PeerHostKeyChanged
		if !errors.As(err, &changed) || !errors.Is(err, ErrPeerHostKeyChanged) || changed.Presented != named(c.shown) ||
			err.Error() != ErrPeerHostKeyChanged.Error()+"; it showed "+named(c.shown) {
			t.Fatalf("%s: %v (%+v), want %q", c.name, err, changed, named(c.shown))
		}
		if r.signins.Load() != 0 || r.connections.Load() != c.connections {
			t.Fatalf("%s: %d sign-ins over %d connections", c.name, r.signins.Load(), r.connections.Load())
		}
	}

	// The pinned key is not a changed key, even when sign-in then fails.
	r := serve(t, edKey)
	if err := dial(r.address, edPublic); err == nil || errors.Is(err, ErrPeerHostKeyChanged) || r.signins.Load() == 0 {
		t.Fatal("the pinned key", err, r.signins.Load())
	}
	// Nor is a listener that does not speak SSH.
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			conn.Write([]byte("220 not ssh\r\n"))
			conn.Close()
		}
	}()
	if err := dial(listener.Addr().String(), edPublic); err == nil || errors.Is(err, ErrPeerHostKeyChanged) {
		t.Fatal("a non-SSH listener", err)
	}
}

package crypto

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// TestSSHServesTransitionHostKeysByType: beside its Ed25519 host key the
// server shows an earlier server's ECDSA P-256 and RSA host keys, so a
// client that pinned any of them finds exactly that key when it asks for
// that type. Weak, duplicate, Ed25519 and surplus transition keys are
// refused before anything is served.
func TestSSHServesTransitionHostKeysByType(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, key crypto.PrivateKey) (string, ssh.PublicKey) {
		t.Helper()
		block, err := ssh.MarshalPrivateKey(key, "")
		if err != nil {
			t.Fatal(err)
		}
		file := filepath.Join(dir, name)
		if err = os.WriteFile(file, pem.EncodeToMemory(block), 0o600); err != nil {
			t.Fatal(err)
		}
		signer, err := ssh.NewSignerFromKey(key)
		if err != nil {
			t.Fatal(err)
		}
		return file, signer.PublicKey()
	}
	_, hostKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		t.Fatal(err)
	}
	weakKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	p384Key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, otherEd, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	host, hostPublic := write("host", hostKey)
	ec, ecPublic := write("ecdsa", ecKey)
	rs, rsaPublic := write("rsa", rsaKey)
	weak, _ := write("weak", weakKey)
	p384, _ := write("p384", p384Key)
	ed, _ := write("ed", otherEd)
	secondEC, _ := write("ecdsa-2", mustECDSA(t))

	serve := func(ctx context.Context, transition []string) (net.Listener, chan error) {
		t.Helper()
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() {
			done <- ServeSFTP(ctx, listener, SSHOptions{HostKeyFile: host, TransitionHostKeyFiles: transition, MaxConnections: 2, SessionLimit: 5 * time.Second,
				IdleLimit: time.Second}, func(context.Context, string, SSHPublic) (SSHPrincipal, error) {
				return SSHPrincipal{}, errors.New("denied")
			}, func(context.Context, SSHPrincipal, io.ReadWriteCloser) error { return nil })
		}()
		return listener, done
	}
	for name, transition := range map[string][]string{
		"an RSA key under 3072 bits":    {weak},
		"an ECDSA P-384 key":            {p384},
		"an Ed25519 transition key":     {ed},
		"two keys of one type":          {ec, secondEC},
		"more than two transition keys": {ec, rs, weak},
	} {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		listener, done := serve(ctx, transition)
		select {
		case err := <-done:
			if err == nil || !strings.Contains(err.Error(), "transition host key") {
				t.Fatal(name, err)
			}
		case <-ctx.Done():
			t.Fatal(name, "was served")
		}
		listener.Close()
		cancel()
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	listener, done := serve(ctx, []string{ec, rs})
	defer listener.Close()
	for algorithm, want := range map[string]ssh.PublicKey{ssh.KeyAlgoED25519: hostPublic, ssh.KeyAlgoECDSA256: ecPublic, ssh.KeyAlgoRSASHA512: rsaPublic} {
		var shown ssh.PublicKey
		_, err := ssh.Dial("tcp", listener.Addr().String(), &ssh.ClientConfig{User: "partner", Auth: []ssh.AuthMethod{ssh.Password("unused")},
			HostKeyAlgorithms: []string{algorithm}, Timeout: 5 * time.Second,
			HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
				shown = key
				return nil
			}})
		if err == nil || shown == nil || string(shown.Marshal()) != string(want.Marshal()) {
			t.Fatalf("asking for %s showed %v (%v)", algorithm, shown, err)
		}
	}
	cancel()
	if err := <-done; err != nil && !errors.Is(err, context.Canceled) {
		t.Log("served until cancelled:", err)
	}
}

func mustECDSA(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

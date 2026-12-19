package crypto

import (
	"context"
	"crypto/ed25519"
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

// TestSSHAnnouncesComingHostKeysAndProvesThem: after sign-in the server
// names every host key it holds, the announced ones last, and signs this
// connection's session identifier with any of them when the client asks,
// exactly as OpenSSH's UpdateHostKeys expects. RSA proofs use the RSA
// algorithm the key exchange used, or rsa-sha2-512. A key it does not hold,
// a malformed request and a third proof are refused; nothing is announced
// when no key is; weak, repeated and surplus announced keys stop the server
// at start; and RSA host keys never sign with SHA-1 (ssh-rsa).
func TestSSHAnnouncesComingHostKeysAndProvesThem(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, key any) (string, ssh.PublicKey) {
		t.Helper()
		return writeHostKey(t, dir, name, key)
	}
	_, hostKey, _ := ed25519.GenerateKey(rand.Reader)
	_, nextKey, _ := ed25519.GenerateKey(rand.Reader)
	rsaKey, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		t.Fatal(err)
	}
	weakKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	host, hostPublic := write("host", hostKey)
	rs, rsaPublic := write("rsa", rsaKey)
	next, nextPublic := write("next", nextKey)
	nextEC, nextECPublic := write("next-ecdsa", mustECDSA(t))
	weak, _ := write("weak", weakKey)
	_, unknownKey, _ := ed25519.GenerateKey(rand.Reader)
	_, unknownPublic := write("unknown", unknownKey)
	_, clientKey, _ := ed25519.GenerateKey(rand.Reader)
	client, err := ssh.NewSignerFromKey(clientKey)
	if err != nil {
		t.Fatal(err)
	}

	serve := func(ctx context.Context, announced []string) (net.Listener, chan error) {
		t.Helper()
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() {
			done <- ServeSFTP(ctx, listener, SSHOptions{HostKeyFile: host, TransitionHostKeyFiles: []string{rs}, AnnouncedHostKeyFiles: announced,
				MaxConnections: 4, SessionLimit: 20 * time.Second, IdleLimit: 10 * time.Second},
				func(context.Context, string, SSHPublic) (SSHPrincipal, error) {
					return SSHPrincipal{Actor: "partner"}, nil
				},
				func(context.Context, SSHPrincipal, io.ReadWriteCloser) error { return nil })
		}()
		return listener, done
	}
	for name, announced := range map[string][]string{
		"an RSA key under 3072 bits":     {weak},
		"the served host key":            {host},
		"the served transition key":      {rs},
		"one key twice":                  {next, next},
		"more than three announced keys": {next, nextEC, weak, rs},
	} {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		listener, done := serve(ctx, announced)
		select {
		case err := <-done:
			if err == nil || !strings.Contains(err.Error(), "announced SSH host key") {
				t.Fatal(name, err)
			}
		case <-ctx.Done():
			t.Fatal(name, "was served")
		}
		listener.Close()
		cancel()
	}

	dial := func(t *testing.T, address string, algorithms []string) (ssh.Conn, <-chan *ssh.Request, error) {
		t.Helper()
		raw, err := net.DialTimeout("tcp", address, 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { raw.Close() })
		conn, _, requests, err := ssh.NewClientConn(raw, address, &ssh.ClientConfig{User: "partner", Auth: []ssh.AuthMethod{ssh.PublicKeys(client)},
			HostKeyAlgorithms: algorithms, Timeout: 5 * time.Second, HostKeyCallback: ssh.FixedHostKey(map[string]ssh.PublicKey{
				ssh.KeyAlgoED25519: hostPublic, ssh.KeyAlgoRSASHA256: rsaPublic, ssh.KeyAlgoRSASHA512: rsaPublic, ssh.KeyAlgoRSA: rsaPublic}[algorithms[0]])})
		if err == nil {
			t.Cleanup(func() { conn.Close() })
		}
		return conn, requests, err
	}
	blobs := func(keys ...ssh.PublicKey) []byte {
		var out []byte
		for _, key := range keys {
			out = append(out, ssh.Marshal(struct{ Key []byte }{key.Marshal()})...)
		}
		return out
	}
	// verify checks one signature per named key, in order, over the purpose
	// string, this session's identifier and the key.
	verify := func(t *testing.T, conn ssh.Conn, reply []byte, keys ...ssh.PublicKey) []string {
		t.Helper()
		var formats []string
		for _, key := range keys {
			var named struct {
				Signature []byte
				Rest      []byte `ssh:"rest"`
			}
			var signature ssh.Signature
			if ssh.Unmarshal(reply, &named) != nil || ssh.Unmarshal(named.Signature, &signature) != nil {
				t.Fatalf("unreadable proof for %s", key.Type())
			}
			reply = named.Rest
			data := ssh.Marshal(struct {
				Purpose      string
				Session, Key []byte
			}{"hostkeys-prove-00@openssh.com", conn.SessionID(), key.Marshal()})
			if err := key.Verify(data, &signature); err != nil {
				t.Fatalf("the %s proof does not verify: %v", key.Type(), err)
			}
			formats = append(formats, signature.Format)
		}
		if len(reply) != 0 {
			t.Fatal("the proof carries more than one signature per key")
		}
		return formats
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	listener, done := serve(ctx, []string{next, nextEC})
	defer listener.Close()
	address := listener.Addr().String()

	// Exchanged with Ed25519: the RSA proof uses rsa-sha2-512.
	conn, requests, err := dial(t, address, []string{ssh.KeyAlgoED25519})
	if err != nil {
		t.Fatal(err)
	}
	select {
	case announcement := <-requests:
		if announcement.Type != "hostkeys-00@openssh.com" || announcement.WantReply || string(announcement.Payload) != string(blobs(hostPublic, rsaPublic, nextPublic, nextECPublic)) {
			t.Fatalf("announced %s (reply %v)", announcement.Type, announcement.WantReply)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no host keys were announced")
	}
	ok, reply, err := conn.SendRequest("hostkeys-prove-00@openssh.com", true, blobs(nextPublic, nextECPublic, rsaPublic))
	if err != nil || !ok {
		t.Fatal("the announced keys were not proven", err)
	}
	if formats := verify(t, conn, reply, nextPublic, nextECPublic, rsaPublic); formats[2] != ssh.KeyAlgoRSASHA512 {
		t.Fatal("RSA proof after an Ed25519 exchange used", formats[2])
	}
	if ok, _, err = conn.SendRequest("hostkeys-prove-00@openssh.com", true, blobs(nextPublic, unknownPublic)); err != nil || ok {
		t.Fatal("a key the server does not hold was proven")
	}
	if ok, _, err = conn.SendRequest("hostkeys-prove-00@openssh.com", true, blobs(nextPublic)); err != nil || ok {
		t.Fatal("a third proof on one connection was answered")
	}

	// Exchanged with RSA SHA-256: the RSA proof uses the same algorithm.
	conn, requests, err = dial(t, address, []string{ssh.KeyAlgoRSASHA256})
	if err != nil {
		t.Fatal(err)
	}
	<-requests
	if ok, reply, err = conn.SendRequest("hostkeys-prove-00@openssh.com", true, blobs(rsaPublic, nextPublic)); err != nil || !ok {
		t.Fatal("the RSA exchange's proof was refused", err)
	}
	if formats := verify(t, conn, reply, rsaPublic, nextPublic); formats[0] != ssh.KeyAlgoRSASHA256 {
		t.Fatal("RSA proof after an rsa-sha2-256 exchange used", formats[0])
	}
	if ok, _, err = conn.SendRequest("hostkeys-prove-00@openssh.com", true, blobs(nextPublic)[:9]); err != nil || ok {
		t.Fatal("a malformed proof request was answered")
	}

	// RSA host keys never sign with SHA-1.
	if _, _, err = dial(t, address, []string{ssh.KeyAlgoRSA}); err == nil {
		t.Fatal("the RSA host key signed an ssh-rsa (SHA-1) exchange")
	}
	cancel()
	if err := <-done; err != nil && !errors.Is(err, context.Canceled) {
		t.Log("served until cancelled:", err)
	}

	// With no key announced: no announcement, and no proofs.
	ctx, cancel = context.WithCancel(context.Background())
	defer cancel()
	listener, done = serve(ctx, nil)
	defer listener.Close()
	conn, requests, err = dial(t, listener.Addr().String(), []string{ssh.KeyAlgoED25519})
	if err != nil {
		t.Fatal(err)
	}
	// The server would announce before answering anything, and requests
	// are delivered in order, so after this round trip any announcement
	// would already be waiting.
	if ok, _, err = conn.SendRequest("keepalive@openssh.com", true, nil); err != nil || ok {
		t.Fatal("keepalive", ok, err)
	}
	select {
	case request := <-requests:
		t.Fatal("announced with no key to announce:", request.Type)
	default:
	}
	if ok, _, err = conn.SendRequest("hostkeys-prove-00@openssh.com", true, blobs(hostPublic)); err != nil || ok {
		t.Fatal("a proof was answered with no key announced")
	}
	cancel()
	<-done
}

// writeHostKey writes a private host key as an owner-only OpenSSH key file,
// as ssh-keygen would, and returns its path and public key.
func writeHostKey(t *testing.T, dir, name string, key any) (string, ssh.PublicKey) {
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

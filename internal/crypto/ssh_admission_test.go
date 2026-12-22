package crypto

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// The server asks whether a peer may come in before it reads a byte from
// it, and says when it has gone. A session that is refused for a reason its
// client may read tells the client's SSH program that reason.
func TestSSHAdmissionAndNotices(t *testing.T) {
	dir := t.TempDir()
	private, public := filepath.Join(dir, "host.key"), filepath.Join(dir, "host.pub")
	if err := GenerateSSHHostIdentity(private, public); err != nil {
		t.Fatal(err)
	}
	wire, err := os.ReadFile(public)
	if err != nil {
		t.Fatal(err)
	}
	host, _, _, _, err := ssh.ParseAuthorizedKey(wire)
	if err != nil {
		t.Fatal(err)
	}
	_, identity, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer Clear(identity)
	signer, err := ssh.NewSignerFromKey(identity)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	open, left, finished := make(chan bool, 1), make(chan struct{}, 4), make(chan error, 1)
	go func() {
		finished <- ServeSFTP(ctx, listener, SSHOptions{HostKeyFile: private, SessionLimit: 10 * time.Second, IdleLimit: 5 * time.Second,
			Admit: func(peer net.Addr) (func(), bool) {
				if !strings.HasPrefix(peer.String(), "127.0.0.1:") {
					t.Error("peer", peer)
				}
				return func() { left <- struct{}{} }, <-open
			}},
			func(context.Context, string, SSHPublic) (SSHPrincipal, error) { return SSHPrincipal{Actor: "a"}, nil },
			func(context.Context, SSHPrincipal, io.ReadWriteCloser) error {
				return SSHNotice("this account has as many sessions open as it may")
			})
	}()
	defer func() {
		cancel()
		if err := <-finished; err != nil {
			t.Error(err)
		}
	}()

	open <- false
	refused, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer refused.Close()
	_ = refused.SetReadDeadline(time.Now().Add(5 * time.Second))
	if n, err := refused.Read(make([]byte, 16)); err == nil || n != 0 {
		t.Fatal("a peer that may not come in was greeted", n, err)
	}
	if len(left) != 0 {
		t.Fatal("a peer that never came in left")
	}

	open <- true
	client, err := ssh.Dial("tcp", listener.Addr().String(), &ssh.ClientConfig{User: "a", Auth: []ssh.AuthMethod{ssh.PublicKeys(signer)}, HostKeyCallback: ssh.FixedHostKey(host), Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	channel, requests, err := client.OpenChannel("session", nil)
	if err != nil {
		t.Fatal(err)
	}
	status := make(chan uint32, 1)
	go func() {
		for r := range requests {
			var exit struct{ Status uint32 }
			if r.Type == "exit-status" && ssh.Unmarshal(r.Payload, &exit) == nil {
				status <- exit.Status
			}
		}
	}()
	if ok, err := channel.SendRequest("subsystem", true, ssh.Marshal(struct{ Name string }{"sftp"})); err != nil || !ok {
		t.Fatal("subsystem request", ok, err)
	}
	told, err := io.ReadAll(channel.Stderr())
	if err != nil || string(told) != "freightctl: this account has as many sessions open as it may\r\n" || <-status != 1 {
		t.Fatalf("a refused session: %v, told %q", err, told)
	}
	client.Close()
	select {
	case <-left:
	case <-time.After(5 * time.Second):
		t.Fatal("nobody was told that the peer has gone")
	}

	// Without a door of its own the number of connections must be sensible.
	if err := ServeSFTP(ctx, listener, SSHOptions{HostKeyFile: private}, nil, nil); err == nil {
		t.Fatal("a server without any limit was started")
	}
}

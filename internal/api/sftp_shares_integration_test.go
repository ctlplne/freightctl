//go:build integration

package api

import (
	"bytes"
	"context"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/sftpd"
	"github.com/ctlplne/freightctl/internal/store"
)

// twoAddresses is one server reached at two addresses.
type twoAddresses struct {
	net.Listener
	second net.Listener
	conns  chan net.Conn
}

func listenAtTwoAddresses(t *testing.T) *twoAddresses {
	t.Helper()
	first, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	second, err := net.Listen("tcp", "[::1]:0")
	if err != nil {
		t.Fatal("this journey needs the IPv6 loopback address too:", err)
	}
	l := &twoAddresses{Listener: first, second: second, conns: make(chan net.Conn)}
	for _, one := range []net.Listener{first, second} {
		go func() {
			for {
				c, err := one.Accept()
				if err != nil {
					return
				}
				l.conns <- c
			}
		}()
	}
	return l
}
func (l *twoAddresses) Accept() (net.Conn, error) {
	c, ok := <-l.conns
	if !ok {
		return nil, net.ErrClosed
	}
	return c, nil
}
func (l *twoAddresses) Close() error {
	l.second.Close()
	err := l.Listener.Close()
	defer func() { _ = recover() }() // closed twice at most, by the server and the test
	close(l.conns)
	return err
}

// arrivals says how many of a partner's files are on their way.
func arrivals(t *testing.T, service *custody.Service, scope store.Scope) int {
	t.Helper()
	report, err := service.Reconcile(t.Context(), scope)
	if err != nil {
		t.Fatal(err)
	}
	return report.Counts["receiving"]
}

func waitForArrivals(t *testing.T, service *custody.Service, scope store.Scope, want int) {
	t.Helper()
	for deadline := time.Now().Add(30 * time.Second); arrivals(t, service, scope) != want; time.Sleep(50 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("%d files on their way, want %d", arrivals(t, service, scope), want)
		}
	}
}

// Slow SFTP uploads, and strangers who connect and say nothing, take only
// their own share. With stock OpenSSH one account has as many slow uploads
// open as it may: its next one is refused, while its colleague and another
// tenant upload at once. Then one address holds its share of the connections
// without a word, and a client from another address signs in as usual.
func TestSlowSFTPClientsTakeOnlyTheirShare(t *testing.T) {
	service, scope, credential, _, references := browserAPIWithReferences(t, time.Minute)
	service.MaxFile, service.MaxStored = 64<<20, 256<<20
	dir := t.TempDir()
	hostKey, hostPublic := filepath.Join(dir, "host.key"), filepath.Join(dir, "host.pub")
	if err := secure.GenerateSSHHostIdentity(hostKey, hostPublic); err != nil {
		t.Fatal(err)
	}
	hostWire, err := os.ReadFile(hostPublic)
	if err != nil {
		t.Fatal(err)
	}
	transport, err := sftpd.New(service, sftpd.Limits{Connections: 32, Writers: 16})
	if err != nil {
		t.Fatal(err)
	}
	listener := listenAtTwoAddresses(t)
	ctx, stop := context.WithCancel(t.Context())
	served := make(chan error, 1)
	go func() {
		served <- secure.ServeSFTP(ctx, listener, secure.SSHOptions{HostKeyFile: hostKey, Admit: transport.Admit, SessionLimit: 5 * time.Minute, IdleLimit: time.Minute}, service.DB.AllowSSHKey, transport.Session)
	}()
	t.Cleanup(func() { stop(); listener.Close(); <-served })
	port := func(l net.Listener) string { _, p, _ := net.SplitHostPort(l.Addr().String()); return p }
	known := filepath.Join(dir, "known_hosts")
	if err = os.WriteFile(known, []byte("[127.0.0.1]:"+port(listener.Listener)+" "+string(hostWire)+"[::1]:"+port(listener.second)+" "+string(hostWire)), 0o600); err != nil {
		t.Fatal(err)
	}

	// Three accounts: two of one tenant, one of another.
	type person struct{ key, name string }
	enroll := func(label string, scope store.Scope, token string) person {
		t.Helper()
		key := filepath.Join(dir, label+".key")
		if out, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key).CombinedOutput(); err != nil {
			t.Fatal(err, string(out))
		}
		public, err := secure.ReadSSHPublic(key + ".pub")
		if err != nil {
			t.Fatal(err)
		}
		if _, err = store.ManageSSHKey(ctx, references.Admin, token, scope.Tenant, scope.Partner, public, ""); err != nil {
			t.Fatal(err)
		}
		identity, err := service.DB.Identity(ctx, scope)
		if err != nil {
			t.Fatal(err)
		}
		return person{key, identity.SSHUsername}
	}
	tokenOf := func(label string) (string, string) {
		t.Helper()
		path := filepath.Join(dir, label+".token")
		if err := secure.WriteToken(path); err != nil {
			t.Fatal(err)
		}
		secret, err := secure.ReadSecret(path, 64)
		if err != nil {
			t.Fatal(err)
		}
		defer secret.Close()
		return path, secure.Digest(secret.Bytes)
	}
	slowToken := filepath.Join(dir, "slow.token")
	if err = os.WriteFile(slowToken, credential.Bytes, 0o600); err != nil {
		t.Fatal(err)
	}
	slow := enroll("slow", scope, slowToken)
	colleagueToken, colleagueHash := tokenOf("colleague")
	if _, err = service.DB.ChangeAccount(ctx, scope, "colleague", store.AccountCommand{Operation: "create", ID: secure.NewID(), CredentialHash: colleagueHash,
		Policy: &store.AccountPolicy{Label: "colleague", Root: "/", Permissions: []string{"read", "write", "list"}}}); err != nil {
		t.Fatal(err)
	}
	colleague := enroll("colleague", store.Scope{Tenant: scope.Tenant, Partner: scope.Partner, TokenHash: colleagueHash}, colleagueToken)
	otherToken, otherHash := tokenOf("other")
	otherScope := store.Scope{Tenant: secure.NewID(), Partner: secure.NewID(), TokenHash: otherHash}
	if err = store.Provision(ctx, references.Admin, otherScope.Tenant, otherScope.Partner, otherToken); err != nil {
		t.Fatal(err)
	}
	other := enroll("other", otherScope, otherToken)

	big, small := filepath.Join(dir, "big.bin"), filepath.Join(dir, "small.txt")
	if err = os.WriteFile(big, bytes.Repeat([]byte("slow line "), 400_000), 0o600); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(small, []byte("delivery note\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	files := 0
	put := func(p person, host, port, file string, extra ...string) *exec.Cmd {
		files++
		batch := filepath.Join(dir, "batch-"+strconv.Itoa(files))
		if err := os.WriteFile(batch, []byte("put "+file+" /upload-"+strconv.Itoa(files)+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		args := append([]string{"-q", "-b", batch, "-P", port, "-F", "/dev/null", "-oBatchMode=yes", "-oStrictHostKeyChecking=yes", "-oUserKnownHostsFile=" + known, "-oGlobalKnownHostsFile=/dev/null",
			"-oIdentitiesOnly=yes", "-oIdentityAgent=none", "-oProxyCommand=none", "-oConnectTimeout=10", "-i", p.key}, extra...)
		return exec.CommandContext(ctx, "sftp", append(args, p.name+"@"+host)...)
	}
	here := port(listener.Listener)
	mustPut := func(who string, p person, host, port string) {
		t.Helper()
		if out, err := put(p, host, port, small).CombinedOutput(); err != nil {
			t.Fatalf("%s could not upload: %v %s", who, err, out)
		}
	}

	const share = 16 / 4
	var uploads []*exec.Cmd
	for range share {
		cmd := put(slow, "127.0.0.1", here, big, "-l", "64") // 8 KB/s: about eight minutes
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		uploads = append(uploads, cmd)
	}
	end := func() {
		for _, cmd := range uploads {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
		uploads = nil
	}
	defer end()
	waitForArrivals(t, service, scope, share)
	if out, err := put(slow, "127.0.0.1", here, small).CombinedOutput(); err == nil || !strings.Contains(string(out), "Failure") {
		t.Fatalf("one account opened more than its share of uploads: %v %s", err, out)
	}
	mustPut("a colleague", colleague, "127.0.0.1", here)
	mustPut("another tenant", other, "127.0.0.1", here)
	if n := arrivals(t, service, scope); n != share {
		t.Fatal("slow uploads still on their way:", n)
	}
	end()
	waitForArrivals(t, service, scope, 0)
	mustPut("the first account, once its slow uploads ended,", slow, "127.0.0.1", here)

	// Strangers at one address: they connect and say nothing.
	var silent []net.Conn
	for range 32 / 4 {
		c, err := net.Dial("tcp", listener.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		silent = append(silent, c)
	}
	time.Sleep(200 * time.Millisecond)
	if out, err := put(other, "127.0.0.1", here, small).CombinedOutput(); err == nil {
		t.Fatalf("an address got more than its share of connections: %s", out)
	}
	mustPut("a client at another address", other, "[::1]", port(listener.second))
	// They are gone after the time a sign-in may take.
	_ = silent[0].SetReadDeadline(time.Now().Add(15 * time.Second))
	if _, err := silent[0].Read(make([]byte, 64)); err == nil {
		_, err = silent[0].Read(make([]byte, 64)) // the first read is the server's greeting
		if err == nil {
			t.Fatal("a silent connection was kept")
		}
	}
	time.Sleep(time.Second)
	mustPut("a client at the first address again", other, "127.0.0.1", here)
}

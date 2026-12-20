//go:build integration

package ftpsd_test

import (
	"bufio"
	"context"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/ftpsd"
	"github.com/ctlplne/freightctl/internal/proxyhdr"
)

// Behind the gateway every client reaches the server from the link's
// address, so a plain-FTP network rule must judge the client the link names
// in its PROXY header, like a doorman who checks the name on the courier's
// slip rather than the courier. A trusted forwarder's client inside the
// listed network may log in without TLS; one outside it must use TLS; a
// trusted forwarder that names nobody is cut off before the greeting; and
// a peer that is not trusted cannot name anyone, because its header is
// never read as one.
func TestPlainFTPNetworksFollowTheClientATrustedForwarderNames(t *testing.T) {
	f := plainSetup(t)
	confined := f.account(t, "drop", "/partner-drop", "read", "list", "write", "manage_paths")
	_, listed, _ := net.ParseCIDR("10.255.0.0/16")
	_, loopback, _ := net.ParseCIDR("127.0.0.1/32")
	_, elsewhere, _ := net.ParseCIDR("10.1.0.0/16")
	identity, err := secure.LoadFTPSIdentity(f.cert, f.key)
	if err != nil {
		t.Fatal(err)
	}
	serve := func(proxyFrom ...*net.IPNet) string {
		t.Helper()
		server, err := ftpsd.New(f.service, ftpsd.Options{Identity: identity, MaxConnections: 4, MaxWriters: 1, ListLimit: 100, SessionLimit: 30 * time.Second, IdleLimit: 5 * time.Second,
			Plain: &ftpsd.PlainPolicy{Networks: []*net.IPNet{listed}}, ProxyFrom: proxyFrom})
		if err != nil {
			t.Fatal(err)
		}
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(f.ctx)
		done := make(chan error, 1)
		go func() { done <- server.Serve(ctx, l) }()
		t.Cleanup(func() { cancel(); <-done })
		return l.Addr().String()
	}
	// session connects, sends the header (if any) and the commands, and
	// returns every reply line until the server stops answering.
	session := func(address string, client *net.TCPAddr, commands ...string) []string {
		t.Helper()
		c, err := net.DialTimeout("tcp", address, 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(5 * time.Second))
		if client != nil {
			if err = proxyhdr.Write(c, client, c.RemoteAddr().(*net.TCPAddr)); err != nil {
				t.Fatal(err)
			}
		}
		r := bufio.NewReader(c)
		var replies []string
		read := func() bool {
			line, err := r.ReadString('\n')
			if line != "" {
				replies = append(replies, strings.TrimRight(line, "\r\n"))
			}
			return err == nil
		}
		if !read() {
			return replies
		}
		for _, command := range commands {
			if _, err = io.WriteString(c, command+"\r\n"); err != nil {
				break
			}
			if !read() {
				break
			}
		}
		return replies
	}
	user := "USER " + f.root.Tenant + "/" + f.root.Partner
	trusted := serve(loopback)
	inside := session(trusted, &net.TCPAddr{IP: net.ParseIP("10.255.0.7"), Port: 40001}, user, "PASS "+confined, "QUIT")
	if len(inside) < 3 || !strings.HasPrefix(inside[1], "331 ") || !strings.HasPrefix(inside[2], "230 ") {
		t.Fatalf("a listed client named by a trusted forwarder: %q", inside)
	}
	outside := session(trusted, &net.TCPAddr{IP: net.ParseIP("192.0.2.9"), Port: 40001}, user)
	if len(outside) < 2 || !strings.HasPrefix(outside[1], "534 ") {
		t.Fatalf("an unlisted client named by a trusted forwarder: %q", outside)
	}
	if nobody := session(trusted, nil, user); len(nobody) != 0 {
		t.Fatalf("a trusted forwarder that named nobody got %q", nobody)
	}
	// A peer outside the trusted networks cannot name a listed client: its
	// header is never read as one (its signature even reads as QUIT).
	untrusted := serve(elsewhere)
	for _, line := range session(untrusted, &net.TCPAddr{IP: net.ParseIP("10.255.0.7"), Port: 40001}, user, "PASS "+confined) {
		if strings.HasPrefix(line, "331 ") || strings.HasPrefix(line, "230 ") {
			t.Fatalf("an untrusted peer named a listed client and was answered %q", line)
		}
	}
	// Without trusted forwarders nothing changes for direct clients: this
	// loopback client is outside the listed network and must use TLS.
	direct := serve()
	if replies := session(direct, nil, user); len(replies) < 2 || !strings.HasPrefix(replies[1], "534 ") {
		t.Fatalf("a direct unlisted client: %q", replies)
	}
}

// An active relay is only for a server that allows active mode and reads
// the real client from a trusted forwarder, and it must be an IP literal.
func TestActiveRelayNeedsActiveModeAndATrustedForwarder(t *testing.T) {
	f := plainSetup(t)
	identity, err := secure.LoadFTPSIdentity(f.cert, f.key)
	if err != nil {
		t.Fatal(err)
	}
	_, loopback, _ := net.ParseCIDR("127.0.0.1/32")
	options := func(active bool, relay string, from ...*net.IPNet) ftpsd.Options {
		return ftpsd.Options{Identity: identity, MaxConnections: 4, MaxWriters: 1, ListLimit: 100, SessionLimit: 30 * time.Second, IdleLimit: 5 * time.Second,
			EnableActive: active, ActiveRelay: relay, ProxyFrom: from}
	}
	if _, err = ftpsd.New(f.service, options(true, "127.0.0.1:2120", loopback)); err != nil {
		t.Fatal("a valid relay was refused:", err)
	}
	for name, o := range map[string]ftpsd.Options{
		"without active mode":  options(false, "127.0.0.1:2120", loopback),
		"without a forwarder":  options(true, "127.0.0.1:2120"),
		"a hostname":           options(true, "localhost:2120", loopback),
		"no port":              options(true, "127.0.0.1", loopback),
		"an out-of-range port": options(true, "127.0.0.1:70000", loopback),
	} {
		if _, err = ftpsd.New(f.service, o); err == nil {
			t.Fatal(name, "was accepted")
		}
	}
}

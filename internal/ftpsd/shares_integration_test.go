//go:build integration

package ftpsd_test

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/ftpsd"
	"github.com/ctlplne/freightctl/internal/proxyhdr"
	"github.com/ctlplne/freightctl/internal/store"
)

// Slow FTPS uploads take only their own share, with stock curl. One account
// has as many open as it may: its next one is told to come back (450), while
// a colleague and another tenant upload at once.
func TestSlowFTPSClientsTakeOnlyTheirShare(t *testing.T) {
	f := plainSetup(t)
	if version, err := exec.Command("curl", "--version").Output(); err != nil || !bytes.Contains(bytes.SplitN(version, []byte("\n"), 2)[0], []byte("OpenSSL/")) {
		t.Fatal("stock curl built on OpenSSL must be first on PATH for FTPS data connections", err)
	}
	f.service.MaxFile, f.service.MaxStored = 64<<20, 256<<20
	identity, err := secure.LoadFTPSIdentity(f.cert, f.key)
	if err != nil {
		t.Fatal(err)
	}
	server, err := ftpsd.New(f.service, ftpsd.Options{Identity: identity, MaxConnections: 64, MaxWriters: 16, ListLimit: 100, SessionLimit: 5 * time.Minute, IdleLimit: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(f.ctx)
	done := make(chan error, 1)
	go func() { done <- server.Serve(ctx, listener) }()
	t.Cleanup(func() { cancel(); <-done })

	person := func(label string, scope store.Scope, token string) string {
		t.Helper()
		config := filepath.Join(f.dir, label+".curl")
		if err := os.WriteFile(config, []byte("user = \""+scope.Tenant+"/"+scope.Partner+":"+token+"\"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		return config
	}
	slow := person("slow", f.root, f.rootToken)
	colleagueToken := filepath.Join(f.dir, "colleague.token")
	if err = secure.WriteToken(colleagueToken); err != nil {
		t.Fatal(err)
	}
	colleagueSecret := f.readToken(t, colleagueToken)
	if _, err = f.service.DB.ChangeAccount(ctx, f.root, "colleague", store.AccountCommand{Operation: "create", ID: secure.NewID(), CredentialHash: secure.Digest([]byte(colleagueSecret)),
		Policy: &store.AccountPolicy{Label: "colleague", Root: "/", Permissions: []string{"read", "write", "list"}}}); err != nil {
		t.Fatal(err)
	}
	colleague := person("colleague", f.root, colleagueSecret)
	otherToken := filepath.Join(f.dir, "other.token")
	if err = secure.WriteToken(otherToken); err != nil {
		t.Fatal(err)
	}
	otherScope := store.Scope{Tenant: secure.NewID(), Partner: secure.NewID()}
	if err = store.Provision(ctx, os.Getenv("FREIGHTCTL_TEST_ADMIN_FILE"), otherScope.Tenant, otherScope.Partner, otherToken); err != nil {
		t.Fatal(err)
	}
	other := person("other", otherScope, f.readToken(t, otherToken))

	big, small := filepath.Join(f.dir, "big.bin"), filepath.Join(f.dir, "small.txt")
	for file, content := range map[string][]byte{big: bytes.Repeat([]byte("slow line "), 100_000), small: []byte("delivery note\n")} {
		if err = os.WriteFile(file, content, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	files := 0
	put := func(config, folder, file string, extra ...string) *exec.Cmd {
		files++
		return exec.CommandContext(ctx, "curl", append([]string{"--disable", "--config", config, "--silent", "--show-error", "--verbose", "--ssl-reqd", "--cacert", f.cert, "--disable-eprt",
			"--max-time", "100", "--upload-file", file, "ftp://" + listener.Addr().String() + folder + "upload-" + strconv.Itoa(files)}, extra...)...)
	}
	mustPut := func(who, config, folder string) {
		t.Helper()
		if out, err := put(config, folder, small).CombinedOutput(); err != nil {
			t.Fatalf("%s could not upload: %v %s", who, err, out)
		}
	}
	arriving := func() int {
		t.Helper()
		report, err := f.service.Reconcile(ctx, f.root)
		if err != nil {
			t.Fatal(err)
		}
		return report.Counts["receiving"]
	}
	waitFor := func(want int) {
		t.Helper()
		for deadline := time.Now().Add(30 * time.Second); arriving() != want; time.Sleep(50 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("%d files on their way, want %d", arriving(), want)
			}
		}
	}

	const share = 16 / 4
	var uploads []*exec.Cmd
	end := func() {
		for _, cmd := range uploads {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
		uploads = nil
	}
	defer end()
	for range share {
		cmd := put(slow, "/", big, "--limit-rate", "4k")
		if err = cmd.Start(); err != nil {
			t.Fatal(err)
		}
		uploads = append(uploads, cmd)
	}
	waitFor(share)
	if out, err := put(slow, "/", small).CombinedOutput(); err == nil || !bytes.Contains(out, []byte("< 450 ")) || !bytes.Contains(out, []byte("as many uploads open as it may")) {
		t.Fatalf("one account opened more than its share of uploads: %v %s", err, out)
	}
	mustPut("a colleague", colleague, "/partner-drop/")
	mustPut("another tenant", other, "/")
	if n := arriving(); n != share {
		t.Fatal("slow uploads still on their way:", n)
	}
	end()
	waitFor(0)
	mustPut("the first account, once its slow uploads ended,", slow, "/")
}

// Sessions and connections are shared out too. Clients come from many
// addresses here, as a trusted forwarder names them. An account that has its
// share of sessions open is told so when it signs in once more, and another
// account signs in. One address holds its share of the connections without a
// word; its next one is closed, and a client from elsewhere is greeted.
func TestFTPSSessionsAndConnectionsAreSharedOut(t *testing.T) {
	f := plainSetup(t)
	busy, quiet := f.account(t, "busy", "/partner-drop", "read", "list"), f.account(t, "quiet", "/partner-drop", "read", "list")
	_, listed, _ := net.ParseCIDR("10.255.0.0/16")
	_, loopback, _ := net.ParseCIDR("127.0.0.1/32")
	identity, err := secure.LoadFTPSIdentity(f.cert, f.key)
	if err != nil {
		t.Fatal(err)
	}
	server, err := ftpsd.New(f.service, ftpsd.Options{Identity: identity, MaxConnections: 16, MaxWriters: 1, ListLimit: 100, SessionLimit: time.Minute, IdleLimit: 30 * time.Second,
		Plain: &ftpsd.PlainPolicy{Networks: []*net.IPNet{listed}}, ProxyFrom: []*net.IPNet{loopback}})
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(f.ctx)
	done := make(chan error, 1)
	go func() { done <- server.Serve(ctx, listener) }()
	t.Cleanup(func() { cancel(); <-done })
	connect := func(address string) (net.Conn, *bufio.Reader, string) {
		t.Helper()
		c, err := net.DialTimeout("tcp", listener.Addr().String(), 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		_ = c.SetDeadline(time.Now().Add(20 * time.Second))
		if err = proxyhdr.Write(c, &net.TCPAddr{IP: net.ParseIP(address), Port: 40001}, c.RemoteAddr().(*net.TCPAddr)); err != nil {
			t.Fatal(err)
		}
		r := bufio.NewReader(c)
		greeting, _ := r.ReadString('\n')
		return c, r, greeting
	}
	signIn := func(address, token string) (net.Conn, string) {
		t.Helper()
		c, r, greeting := connect(address)
		if !strings.HasPrefix(greeting, "220 ") {
			t.Fatalf("%s was not greeted: %q", address, greeting)
		}
		var reply string
		for _, command := range []string{"USER " + f.root.Tenant + "/" + f.root.Partner, "PASS " + token} {
			if _, err := io.WriteString(c, command+"\r\n"); err != nil {
				t.Fatal(err)
			}
			reply, _ = r.ReadString('\n')
		}
		return c, reply
	}

	const share = 16 / 4
	var sessions []net.Conn
	for i := range share {
		c, reply := signIn("10.255.0."+strconv.Itoa(i+1), busy)
		if !strings.HasPrefix(reply, "230 ") {
			t.Fatal("an account was refused its share of sessions:", reply)
		}
		sessions = append(sessions, c)
	}
	if _, reply := signIn("10.255.0.100", busy); !strings.HasPrefix(reply, "530 ") || !strings.Contains(reply, "as many FTPS sessions open as it may") {
		t.Fatal("one account holds more than its share of sessions:", reply)
	}
	if c, reply := signIn("10.255.0.101", quiet); !strings.HasPrefix(reply, "230 ") {
		t.Fatal("another account was refused:", reply)
	} else {
		c.Close()
	}
	sessions[0].Close()
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(100 * time.Millisecond) {
		c, reply := signIn("10.255.0.102", busy)
		if strings.HasPrefix(reply, "230 ") {
			sessions[0] = c
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the session that ended still counts:", reply)
		}
	}
	for _, c := range sessions {
		c.Close()
	}

	var silent []net.Conn
	for deadline := time.Now().Add(10 * time.Second); len(silent) < share; {
		c, _, greeting := connect("10.255.1.1")
		if strings.HasPrefix(greeting, "220 ") {
			silent = append(silent, c)
		} else if time.Now().After(deadline) {
			t.Fatal("an address was refused its share of connections")
		}
	}
	if _, _, greeting := connect("10.255.1.1"); greeting != "" {
		t.Fatalf("one address holds more than its share of connections: %q", greeting)
	}
	if _, _, greeting := connect("10.255.1.2"); !strings.HasPrefix(greeting, "220 ") {
		t.Fatalf("a client from elsewhere was not greeted: %q", greeting)
	}
}

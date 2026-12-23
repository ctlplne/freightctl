//go:build integration && (linux || darwin)

package main

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
)

// TestClientsBehindTheGatewayAreSeparateMachines: the gateway, its link, the
// HTTPS and the SFTP server run as four processes. Slow stock curl clients
// from one address take that address's share of the HTTPS server, and silent
// ones its share of the SFTP server; stock clients from another address
// still get in, because the servers know each client by its own address and
// not by the link's. A program on the link's host that names no client is
// not let in at all.
func TestClientsBehindTheGatewayAreSeparateMachines(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Minute)
	defer cancel()
	adminRef, runtimeRef := os.Getenv("FREIGHTCTL_TEST_ADMIN_FILE"), os.Getenv("FREIGHTCTL_TEST_RUNTIME_FILE")
	if adminRef == "" || runtimeRef == "" {
		t.Fatal("real PostgreSQL references required")
	}
	dir := privateCLIDirectory(t)
	path := func(name string) string { return filepath.Join(dir, name) }
	root, _ := filepath.Abs("../..")
	binary := path("freightctl")
	build := exec.CommandContext(ctx, "sh", "scripts/go.sh", "build", "-o", binary, "./cmd/freightctl")
	build.Dir = root
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v %s", err, out)
	}
	write := func(name string, data []byte) string {
		t.Helper()
		if err := os.WriteFile(path(name), data, 0o600); err != nil {
			t.Fatal(err)
		}
		return path(name)
	}
	for _, name := range []string{"admin.token", "metrics.token"} {
		if err := secure.WriteToken(path(name)); err != nil {
			t.Fatal(err)
		}
		raw, err := os.ReadFile(path(name))
		if err != nil {
			t.Fatal(err)
		}
		write(name+".header", []byte("Authorization: Bearer "+string(raw)+"\n"))
	}
	scope := store.Scope{Tenant: secure.NewID(), Partner: secure.NewID()}
	if err := store.Provision(ctx, adminRef, scope.Tenant, scope.Partner, path("admin.token")); err != nil {
		t.Fatal(err)
	}
	if err := secure.DevCertificateValid(path("tls.crt"), path("tls.key"), time.Now().Add(-time.Minute), time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := secure.GenerateSSHHostIdentity(path("host.key"), path("host.pub")); err != nil {
		t.Fatal(err)
	}
	free := func(host string) string {
		t.Helper()
		l, err := net.Listen("tcp", net.JoinHostPort(host, "0"))
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		return l.Addr().String()
	}
	pin := func(name string) string {
		t.Helper()
		out, err := exec.CommandContext(ctx, binary, "gateway-identity", "--cert", path(name+".crt"), "--key", path(name+".key"), "--name", name).Output()
		var r struct{ Fingerprint string }
		if err != nil || json.Unmarshal(out, &r) != nil {
			t.Fatal("gateway-identity", err)
		}
		return r.Fingerprint
	}
	httpsServer, sshServer, links := free("127.0.0.1"), free("127.0.0.1"), free("127.0.0.1")
	https4, https6, ssh4, ssh6 := free("127.0.0.1"), free("::1"), free("127.0.0.1"), free("::1")
	config := func(name string, v any) string {
		t.Helper()
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return write(name, raw)
	}
	edgePin, linkPin := pin("edge"), pin("link")
	identity := func(name string) map[string]string {
		return map[string]string{"cert": path(name + ".crt"), "key": path(name + ".key")}
	}
	route := func(name, listen string) map[string]any {
		return map[string]any{"name": name, "listen": listen, "proxy_protocol": true}
	}
	edge := config("edge.json", map[string]any{"link_listen": links, "identity": identity("edge"), "link_fingerprints": []string{linkPin},
		"routes": []any{route("https", https4), route("https-six", https6), route("sftp", ssh4), route("sftp-six", ssh6)}})
	link := config("link.json", map[string]any{"gateway": links, "gateway_fingerprint": edgePin, "identity": identity("link"), "idle_links": 4,
		"routes": []map[string]string{{"name": "https", "target": httpsServer}, {"name": "https-six", "target": httpsServer}, {"name": "sftp", "target": sshServer}, {"name": "sftp-six", "target": sshServer}}})
	launch := func(args ...string) {
		t.Helper()
		log, err := os.Create(path(args[0] + ".log"))
		if err != nil {
			t.Fatal(err)
		}
		c := exec.CommandContext(ctx, binary, args...)
		c.Stdout, c.Stderr = log, log
		if err = c.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_ = c.Process.Signal(os.Interrupt)
			_ = c.Wait()
			log.Close()
			if t.Failed() {
				raw, _ := os.ReadFile(log.Name())
				t.Logf("%s: %.3000s", args[0], raw)
			}
		})
	}
	launch("serve", "--dsn-file", runtimeRef, "--storage", path("custody"), "--listen", httpsServer, "--cert", path("tls.crt"), "--key", path("tls.key"),
		"--metrics-token-file", path("metrics.token"), "--max-requests", "16", "--proxy-from", "127.0.0.1/32")
	launch("gateway", "--config", edge)
	launch("gateway-link", "--config", link)
	curl := func(at, header, target string) (string, string) {
		t.Helper()
		out, err := exec.CommandContext(ctx, "curl", "--silent", "--globoff", "--noproxy", "*", "--max-time", "20", "--cacert", path("tls.crt"), "-H", "@"+path(header),
			"--write-out", "\n%{http_code}", "https://"+at+target).Output()
		if err != nil {
			return string(out), "none: " + err.Error()
		}
		end := strings.LastIndexByte(string(out), '\n')
		return string(out[:end]), string(out[end+1:])
	}
	until := func(what string, done func() bool) {
		t.Helper()
		for deadline := time.Now().Add(45 * time.Second); !done(); time.Sleep(100 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatal(what)
			}
		}
	}
	who := "/v1/tenants/" + scope.Tenant + "/partners/" + scope.Partner + "/identity"
	for _, at := range []string{https4, https6} {
		until("the server is not reached through the gateway", func() bool { _, code := curl(at, "admin.token.header", who); return code == "200" })
	}
	if _, code := curl(httpsServer, "admin.token.header", who); !strings.HasPrefix(code, "none") {
		t.Fatal("a forwarder that names nobody got an answer", code)
	}

	// Four clients begin a request and never end it: a quarter of 16 places.
	for range 4 {
		slow := exec.CommandContext(ctx, "curl", "--silent", "--http1.1", "--noproxy", "*", "--cacert", path("tls.crt"), "-X", "POST", "-T", "-", "-H", "Content-Length: 100",
			"https://"+https4+"/v1/tenants/x/partners/y/browser-session")
		in, err := slow.StdinPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err = slow.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = slow.Process.Kill(); _ = slow.Wait() })
		if _, err = io.WriteString(in, "{"); err != nil {
			t.Fatal(err)
		}
	}
	until("the slow clients did not take their places", func() bool {
		body, _ := curl(https6, "metrics.token.header", "/metrics")
		return strings.Contains(body, "freightctl_http_places_in_use 4\n")
	})
	if body, code := curl(https4, "admin.token.header", who); code != "503" || !strings.Contains(body, "capacity_busy") {
		t.Fatal("one address holds more than its share", code, body)
	}
	if body, code := curl(https6, "admin.token.header", who); code != "200" {
		t.Fatal("slow clients of another address keep this one out", code, body)
	}

	// SFTP: 16 connections, so four for one address.
	launch("serve-sftp", "--dsn-file", runtimeRef, "--storage", path("custody"), "--listen", sshServer, "--ssh-host-key-file", path("host.key"),
		"--ssh-max-connections", "16", "--proxy-from", "127.0.0.1/32")
	hostKey, err := os.ReadFile(path("host.pub"))
	if err != nil {
		t.Fatal(err)
	}
	wire := strings.Fields(string(hostKey))[1]
	scan := func(at string) bool {
		host, port, _ := net.SplitHostPort(at)
		out, _ := exec.CommandContext(ctx, "ssh-keyscan", "-T", "3", "-t", "ed25519", "-p", port, host).Output()
		return strings.Contains(string(out), wire)
	}
	for _, at := range []string{ssh4, ssh6} {
		until("the SFTP server is not reached through the gateway", func() bool { return scan(at) })
	}
	// They come back as often as the server ends them for saying nothing.
	quiet, stop := context.WithCancel(ctx)
	defer stop()
	for range 6 {
		go func() {
			for quiet.Err() == nil {
				c, err := net.Dial("tcp", ssh4)
				if err != nil {
					return
				}
				_ = c.SetReadDeadline(time.Now().Add(20 * time.Second))
				_, _ = io.Copy(io.Discard, c)
				c.Close()
				time.Sleep(10 * time.Millisecond)
			}
		}()
	}
	until("silent clients do not take their share", func() bool { return !scan(ssh4) })
	for range 3 {
		if !scan(ssh6) {
			t.Fatal("silent clients of another address keep this one out of SFTP")
		}
	}
}

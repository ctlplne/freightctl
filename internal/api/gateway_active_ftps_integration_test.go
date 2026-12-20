//go:build integration && (linux || darwin)

package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/ftpsd"
)

// TestGatewayCarriesActiveFTPSDataToStockCurl: stock curl in active mode
// reaches the product FTPS server only through the gateway. Active mode
// turns the data connection around: the server must call the client back,
// and behind a DMZ gateway only the edge can reach the client. So the
// server asks the link's active relay, the link carries the request to the
// edge on its own authenticated connection, and the edge dials the client
// back only because that client is connected on the route right now. TLS
// stays end to end. An upload over EPRT and a download over PORT keep their
// exact bytes, both processes log the active sessions, and neither logs the
// credential.
func TestGatewayCarriesActiveFTPSDataToStockCurl(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	if version, err := exec.Command("curl", "--version").Output(); err != nil || !bytes.Contains(bytes.SplitN(version, []byte("\n"), 2)[0], []byte("OpenSSL/")) {
		t.Fatal("stock curl built on OpenSSL must be first on PATH for FTPS data connections", err)
	}
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	private := t.TempDir()
	binary := filepath.Join(private, "freightctl")
	build := exec.CommandContext(ctx, "sh", "scripts/go.sh", "build", "-trimpath", "-buildvcs=false", "-o", binary, "./cmd/freightctl")
	build.Dir = root
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v %s", err, secure.Digest(out))
	}
	service, scope, admin, _ := browserAPI(t, 10*time.Minute)
	free := func() string {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		return l.Addr().String()
	}
	relay := free()
	// The link is the only forwarder the server trusts to name clients, and
	// its relay is the only way the server's active data leaves.
	_, loopback, _ := net.ParseCIDR("127.0.0.1/32")
	cert, key := filepath.Join(private, "ftps.crt"), filepath.Join(private, "ftps.key")
	if err = secure.DevCertificate(cert, key); err != nil {
		t.Fatal(err)
	}
	identity, err := secure.LoadFTPSIdentity(cert, key)
	if err != nil {
		t.Fatal(err)
	}
	server, err := ftpsd.New(service, ftpsd.Options{Identity: identity, MaxConnections: 4, MaxWriters: 1, ListLimit: 100, SessionLimit: time.Minute, IdleLimit: 30 * time.Second,
		EnableActive: true, ActiveRelay: relay, ProxyFrom: []*net.IPNet{loopback}})
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	sctx, stop := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- server.Serve(sctx, l) }()
	t.Cleanup(func() { stop(); <-done })
	control := l.Addr().String()

	edgeDir, linkDir := filepath.Join(private, "dmz"), filepath.Join(private, "inside")
	for _, d := range []string{edgeDir, linkDir} {
		if err = os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	pin := func(dir, name string) string {
		out, err := exec.CommandContext(ctx, binary, "gateway-identity", "--cert", filepath.Join(dir, name+".crt"), "--key", filepath.Join(dir, name+".key"), "--name", name).Output()
		var r struct {
			Fingerprint string `json:"fingerprint"`
		}
		if err != nil || json.Unmarshal(out, &r) != nil {
			t.Fatal("gateway-identity", err)
		}
		return r.Fingerprint
	}
	edgePin, linkPin := pin(edgeDir, "edge"), pin(linkDir, "link")
	linkPort, edgeControl := free(), free()
	writeJSON := func(path string, v any) {
		b, _ := json.Marshal(v)
		if err := os.WriteFile(path, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	writeJSON(filepath.Join(edgeDir, "gateway.json"), map[string]any{"link_listen": linkPort,
		"identity":          map[string]string{"cert": filepath.Join(edgeDir, "edge.crt"), "key": filepath.Join(edgeDir, "edge.key")},
		"link_fingerprints": []string{linkPin}, "pair_timeout_seconds": 2,
		"routes": []map[string]any{{"name": "ftps", "listen": edgeControl, "proxy_protocol": true, "active_data": true}}})
	writeJSON(filepath.Join(linkDir, "link.json"), map[string]any{"gateway": linkPort, "gateway_fingerprint": edgePin,
		"identity": map[string]string{"cert": filepath.Join(linkDir, "link.crt"), "key": filepath.Join(linkDir, "link.key")}, "idle_links": 4,
		"routes": []map[string]any{{"name": "ftps", "target": control, "active_listen": relay, "active_from": []string{"127.0.0.1/32"}}}})
	launch := func(dir, command, config string) {
		t.Helper()
		f, err := os.OpenFile(filepath.Join(private, command+".log"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		c := exec.Command(binary, command, "--config", filepath.Join(dir, config))
		c.Dir, c.Stdout, c.Stderr = dir, f, f
		if err = c.Start(); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() { done <- c.Wait(); f.Close() }()
		t.Cleanup(func() { c.Process.Kill(); <-done })
	}
	launch(edgeDir, "gateway", "gateway.json")
	launch(linkDir, "gateway-link", "link.json")

	if err = os.WriteFile(filepath.Join(private, "curl.config"), []byte("user = \""+scope.Tenant+"/"+scope.Partner+":"+string(admin.Bytes)+"\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// --ftp-port makes curl listen on its own address and send EPRT (or PORT
	// with --disable-eprt): the server must come to the client.
	curl := func(args ...string) (int, string) {
		t.Helper()
		var stderr bytes.Buffer
		c := exec.CommandContext(ctx, "curl", append([]string{"--disable", "--config", filepath.Join(private, "curl.config"), "--silent", "--show-error", "--ssl-reqd",
			"--cacert", cert, "--ftp-port", "127.0.0.1", "--max-time", "20"}, args...)...)
		c.Stderr = &stderr
		err := c.Run()
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			return exit.ExitCode(), stderr.String()
		}
		if err != nil {
			t.Fatal(err)
		}
		return 0, ""
	}
	_, controlPort, _ := net.SplitHostPort(edgeControl)
	edgeURL := "ftp://127.0.0.1:" + controlPort
	for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(200 * time.Millisecond) {
		code, out := curl("--list-only", edgeURL+"/")
		if code == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("no active-mode FTPS listing through the gateway: exit %d %s", code, out)
		}
	}
	payload := make([]byte, 3<<20)
	secure.FillRandom(payload)
	upload := filepath.Join(private, "payload.bin")
	if err = os.WriteFile(upload, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	if code, out := curl("-T", upload, edgeURL+"/active-through-gateway.bin"); code != 0 {
		t.Fatalf("EPRT upload through the gateway: exit %d %s", code, out)
	}
	_, stream, err := service.DownloadPath(ctx, scope, "/active-through-gateway.bin")
	if err != nil {
		t.Fatal(err)
	}
	stored, _ := io.ReadAll(stream)
	stream.Close()
	if !bytes.Equal(stored, payload) {
		t.Fatal("the active-mode upload through the gateway differs")
	}
	got := filepath.Join(private, "got.bin")
	if code, out := curl("--disable-eprt", "--output", got, edgeURL+"/active-through-gateway.bin"); code != 0 {
		t.Fatalf("PORT download through the gateway: exit %d %s", code, out)
	}
	if b, _ := os.ReadFile(got); !bytes.Equal(b, payload) {
		t.Fatal("the PORT download through the gateway differs")
	}
	// Each session's end is logged when its splice finishes, just after
	// curl exits.
	var edgeLog, linkLog []byte
	ended, relayed := 0, 0
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(100 * time.Millisecond) {
		edgeLog, _ = os.ReadFile(filepath.Join(private, "gateway.log"))
		linkLog, _ = os.ReadFile(filepath.Join(private, "gateway-link.log"))
		ended, relayed = strings.Count(string(edgeLog), `"event":"active_session_ended"`), strings.Count(string(linkLog), `"event":"active_relay_ended"`)
		if ended >= 3 && relayed >= 3 || time.Now().After(deadline) {
			break
		}
	}
	if ended < 3 || relayed < 3 || strings.Contains(string(edgeLog), string(admin.Bytes)) || strings.Contains(string(linkLog), string(admin.Bytes)) {
		t.Fatalf("the edge logged %d dial-backs and the link %d relays for three data connections, or a log holds the credential", ended, relayed)
	}
	t.Logf("stock curl carried %d bytes up over EPRT and down over PORT, each data connection dialed back by the edge", len(payload))
}

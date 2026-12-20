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
	"strconv"
	"strings"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/ftpsd"
)

// TestGatewayCarriesFTPSControlAndPassiveDataToStockCurl: stock curl reaches
// the product FTPS server only through the gateway's ports, like a caller
// who dials the hotel's public number and its public room extensions, never
// the rooms themselves. The control connection crosses one route and each
// passive data connection crosses a port-range route, port for port, to the
// server's own passive ports, which it announces as the edge's. TLS is end
// to end, so each data connection still resumes the control session's TLS
// session through the gateway. Both routes name the client in a PROXY
// header the server reads because it trusts the link. An upload over EPSV
// and a download over PASV keep their exact bytes, and the edge logs only
// routes, never the credential.
func TestGatewayCarriesFTPSControlAndPassiveDataToStockCurl(t *testing.T) {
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
	const ports = 4
	// run finds ports consecutive free loopback ports.
	run := func() int {
		t.Helper()
		var b [2]byte
		for attempt := 0; attempt < 200; attempt++ {
			secure.FillRandom(b[:])
			base := 20000 + (int(b[0])<<8|int(b[1]))%40000
			var ls []net.Listener
			for k := 0; k < ports; k++ {
				l, err := net.Listen("tcp", "127.0.0.1:"+strconv.Itoa(base+k))
				if err != nil {
					break
				}
				ls = append(ls, l)
			}
			for _, l := range ls {
				l.Close()
			}
			if len(ls) == ports {
				return base
			}
		}
		t.Fatal("no run of free ports")
		return 0
	}
	edgeData, serverData := run(), run()
	for serverData < edgeData+ports && edgeData < serverData+ports {
		serverData = run()
	}
	// The link is the only forwarder the server trusts to name clients.
	_, loopback, _ := net.ParseCIDR("127.0.0.1/32")
	cert, key := filepath.Join(private, "ftps.crt"), filepath.Join(private, "ftps.key")
	if err = secure.DevCertificate(cert, key); err != nil {
		t.Fatal(err)
	}
	identity, err := secure.LoadFTPSIdentity(cert, key)
	if err != nil {
		t.Fatal(err)
	}
	serveFTPS := func(exposed int) string { // exposed: the first port clients are told
		t.Helper()
		server, err := ftpsd.New(service, ftpsd.Options{Identity: identity, MaxConnections: 4, MaxWriters: 1, ListLimit: 100, SessionLimit: time.Minute, IdleLimit: 30 * time.Second,
			Passive: &ftpsd.PassiveRange{Host: "127.0.0.1", Exposed: exposed, Listened: serverData, Count: ports}, ProxyFrom: []*net.IPNet{loopback}})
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
		return l.Addr().String()
	}
	control := serveFTPS(edgeData)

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
	free := func() string {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		return l.Addr().String()
	}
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
		"routes": []map[string]any{{"name": "ftps", "listen": edgeControl, "proxy_protocol": true},
			{"name": "ftps-data", "listen": "127.0.0.1:" + strconv.Itoa(edgeData), "ports": ports, "proxy_protocol": true}}})
	writeJSON(filepath.Join(linkDir, "link.json"), map[string]any{"gateway": linkPort, "gateway_fingerprint": edgePin,
		"identity": map[string]string{"cert": filepath.Join(linkDir, "link.crt"), "key": filepath.Join(linkDir, "link.key")}, "idle_links": 4,
		"routes": []map[string]any{{"name": "ftps", "target": control}, {"name": "ftps-data", "target": "127.0.0.1:" + strconv.Itoa(serverData), "ports": ports}}})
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
	curl := func(address string, args ...string) (int, string) {
		t.Helper()
		var stderr bytes.Buffer
		c := exec.CommandContext(ctx, "curl", append([]string{"--disable", "--config", filepath.Join(private, "curl.config"), "--silent", "--show-error", "--ssl-reqd",
			"--cacert", cert, "--disable-eprt", "--max-time", "20"}, args...)...)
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
		if code, _ := curl(edgeURL, "--list-only", edgeURL+"/"); code == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("no FTPS listing through the gateway")
		}
	}
	payload := make([]byte, 3<<20)
	secure.FillRandom(payload)
	upload := filepath.Join(private, "payload.bin")
	if err = os.WriteFile(upload, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	// EPSV (curl's default) names only the port: the client returns to the
	// edge's address.
	if code, out := curl(edgeURL, "-T", upload, edgeURL+"/through-gateway.bin"); code != 0 {
		t.Fatalf("upload through the gateway: exit %d %s", code, out)
	}
	_, stream, err := service.DownloadPath(ctx, scope, "/through-gateway.bin")
	if err != nil {
		t.Fatal(err)
	}
	stored, _ := io.ReadAll(stream)
	stream.Close()
	if !bytes.Equal(stored, payload) {
		t.Fatal("the upload through the gateway differs")
	}
	// PASV names the address too: the server announces the edge's.
	got := filepath.Join(private, "got.bin")
	if code, out := curl(edgeURL, "--disable-epsv", "--output", got, edgeURL+"/through-gateway.bin"); code != 0 {
		t.Fatalf("PASV download through the gateway: exit %d %s", code, out)
	}
	if b, _ := os.ReadFile(got); !bytes.Equal(b, payload) {
		t.Fatal("the PASV download through the gateway differs")
	}
	logged, _ := os.ReadFile(filepath.Join(private, "gateway.log"))
	if !strings.Contains(string(logged), `"route":"ftps-data-`) || strings.Contains(string(logged), string(admin.Bytes)) {
		t.Fatal("the edge did not carry the data ports, or logged the credential")
	}
	t.Logf("stock curl carried %d bytes up over EPSV and down over PASV through the gateway's control route and %d-port data range", len(payload), ports)
}

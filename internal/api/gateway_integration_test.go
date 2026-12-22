//go:build integration && (linux || darwin)

package api

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/sftpd"
	"github.com/ctlplne/freightctl/internal/store"
)

// A perimeter gateway and an internal link run as separate freightctl
// processes. Stock curl and stock scp reach the real HTTPS API and the product
// SFTP server only through the gateway's route ports. Client TLS and SSH are
// verified against the internal servers' own identities, so the perimeter
// never terminates them. The edge's folder holds only its own link identity
// and configuration: no payload, server key, credential or internal address.
func TestGatewayProcessesCarryStockClientsWithoutHoldingPayloadOrServerKeys(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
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

	// Internal services: the HTTPS API on PostgreSQL and the product SFTP server.
	service, scope, admin, https := browserAPI(t, 10*time.Minute)
	adminReference := browserAdminReference(t, service)
	identity, err := service.DB.Identity(ctx, scope)
	if err != nil {
		t.Fatal(err)
	}
	token := string(admin.Bytes)
	tokenPath := filepath.Join(private, "owner.token")
	if err = os.WriteFile(tokenPath, admin.Bytes, 0o600); err != nil {
		t.Fatal(err)
	}
	clientKey := filepath.Join(private, "client.key")
	if out, err := exec.CommandContext(ctx, "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", clientKey).CombinedOutput(); err != nil {
		t.Fatal(err, string(out))
	}
	public, err := secure.ReadSSHPublic(clientKey + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = store.ManageSSHKey(ctx, adminReference, tokenPath, scope.Tenant, scope.Partner, public, ""); err != nil {
		t.Fatal(err)
	}
	hostKey, hostPublic := filepath.Join(private, "host.key"), filepath.Join(private, "host.pub")
	if err = secure.GenerateSSHHostIdentity(hostKey, hostPublic); err != nil {
		t.Fatal(err)
	}
	hostWire, err := os.ReadFile(hostPublic)
	if err != nil {
		t.Fatal(err)
	}
	transport, err := sftpd.New(service, sftpd.Limits{Connections: 4, Writers: 2})
	if err != nil {
		t.Fatal(err)
	}
	sshListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	sshCtx, stopSSH := context.WithCancel(ctx)
	sshDone := make(chan error, 1)
	go func() {
		sshDone <- secure.ServeSFTP(sshCtx, sshListener, secure.SSHOptions{HostKeyFile: hostKey, MaxConnections: 4, SessionLimit: time.Minute, IdleLimit: 10 * time.Second},
			service.DB.AllowSSHKey, transport.Session)
	}()
	t.Cleanup(func() { stopSSH(); sshListener.Close(); <-sshDone })
	apiAddress := strings.TrimPrefix(https.URL, "https://")
	caPath := filepath.Join(private, "api-ca.pem")
	if err = os.WriteFile(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: https.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}

	// The perimeter and the private network each get their own folder.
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
		if err != nil || json.Unmarshal(out, &r) != nil || !secure.ValidGatewayFingerprint(r.Fingerprint) {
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
	linkPort, httpsRoute, sftpRoute, healthAddress := free(), free(), free(), free()
	writeJSON := func(path string, v any) {
		b, _ := json.Marshal(v)
		if err := os.WriteFile(path, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	writeJSON(filepath.Join(edgeDir, "gateway.json"), map[string]any{"link_listen": linkPort, "health_listen": healthAddress,
		"identity":          map[string]string{"cert": filepath.Join(edgeDir, "edge.crt"), "key": filepath.Join(edgeDir, "edge.key")},
		"link_fingerprints": []string{linkPin}, "pair_timeout_seconds": 2,
		"routes": []map[string]any{{"name": "https", "listen": httpsRoute}, {"name": "sftp", "listen": sftpRoute, "max_sessions": 2}}})
	writeJSON(filepath.Join(linkDir, "link.json"), map[string]any{"gateway": linkPort, "gateway_fingerprint": edgePin,
		"identity": map[string]string{"cert": filepath.Join(linkDir, "link.crt"), "key": filepath.Join(linkDir, "link.key")},
		"routes":   []map[string]string{{"name": "https", "target": apiAddress}, {"name": "sftp", "target": sshListener.Addr().String()}}, "idle_links": 2})
	type proc struct {
		cmd  *exec.Cmd
		log  string
		done chan error
	}
	launch := func(dir, command, config string) *proc {
		t.Helper()
		p := &proc{log: filepath.Join(private, command+"-"+secure.NewID()+".log"), done: make(chan error, 1)}
		f, err := os.OpenFile(p.log, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		p.cmd = exec.Command(binary, command, "--config", filepath.Join(dir, config))
		p.cmd.Dir, p.cmd.Stdout, p.cmd.Stderr = dir, f, f
		if err = p.cmd.Start(); err != nil {
			t.Fatal(err)
		}
		go func() { p.done <- p.cmd.Wait(); f.Close() }()
		t.Cleanup(func() {
			if p.cmd.ProcessState == nil {
				p.cmd.Process.Kill()
				<-p.done
			}
		})
		return p
	}
	edge := launch(edgeDir, "gateway", "gateway.json")
	link := launch(linkDir, "gateway-link", "link.json")

	// Stock clients use the gateway's port but verify the internal servers.
	_, httpsPort, _ := net.SplitHostPort(httpsRoute)
	_, sftpPort, _ := net.SplitHostPort(sftpRoute)
	headerFile := filepath.Join(private, "auth.header")
	if err = os.WriteFile(headerFile, []byte("Authorization: Bearer "+token+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	base := "https://127.0.0.1:" + httpsPort + "/v1/tenants/" + scope.Tenant + "/partners/" + scope.Partner
	curl := func(args ...string) ([]byte, error) {
		all := append([]string{"--silent", "--show-error", "--fail", "--max-time", "20", "--cacert", caPath, "-H", "@" + headerFile}, args...)
		return exec.CommandContext(ctx, "curl", all...).Output()
	}
	payload := bytes.Repeat([]byte("gateway-carried-artifact;"), 40000)
	upload := filepath.Join(private, "payload.dat")
	if err = os.WriteFile(upload, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	put := func(path string) error {
		_, err := curl("-X", "PUT", "-T", upload, "-H", "Content-Type: application/octet-stream", "-H", "X-Content-SHA256: "+secure.Digest(payload),
			"-H", "X-File-Size: "+itoa(len(payload)), "-H", "Idempotency-Key: gateway-"+secure.NewID()[:8], base+"/namespace/file?path="+path)
		return err
	}
	// The link needs a moment to open its first connections.
	for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(200 * time.Millisecond) {
		if err = put("/via-gateway-https.dat"); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("no HTTPS upload through the gateway", err)
		}
	}
	got, err := curl(base + "/namespace/file?path=/via-gateway-https.dat")
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatal("HTTPS download through the gateway differs", err)
	}
	// The edge's own health, read with stock curl on its loopback address:
	// ready while a link waits, and counting what crossed.
	health := func(path string) (string, string) {
		t.Helper()
		out, err := exec.CommandContext(ctx, "curl", "--silent", "--max-time", "5", "--write-out", "\n%{http_code}", "http://"+healthAddress+path).Output()
		if err != nil {
			t.Fatal("curl the edge's health", err)
		}
		i := bytes.LastIndexByte(out, '\n')
		return string(out[:i]), string(out[i+1:])
	}
	if body, code := health("/readyz"); code != "200" || !strings.Contains(body, `"ready":true`) {
		t.Fatalf("edge readiness with a link: %s %s", code, body)
	}
	direct := func(path string) []byte {
		t.Helper()
		_, raw := exchangeAPIRequest(t, https, "GET", "/v1/tenants/"+scope.Tenant+"/partners/"+scope.Partner+"/namespace/file?path="+path, nil,
			map[string]string{"Authorization": "Bearer " + token}, nil, 200)
		return raw
	}
	if !bytes.Equal(direct("/via-gateway-https.dat"), payload) {
		t.Fatal("custody bytes differ from what crossed the gateway")
	}

	// scp's strict host checking accepts only the internal server's own key
	// for the gateway's address: the SSH session ends inside, not at the edge.
	known := filepath.Join(private, "known_hosts")
	if err = os.WriteFile(known, append([]byte("[127.0.0.1]:"+sftpPort+" "), hostWire...), 0o600); err != nil {
		t.Fatal(err)
	}
	scpArgs := []string{"-q", "-B", "-P", sftpPort, "-F", "/dev/null", "-oBatchMode=yes", "-oStrictHostKeyChecking=yes", "-oUserKnownHostsFile=" + known,
		"-oGlobalKnownHostsFile=/dev/null", "-oIdentitiesOnly=yes", "-oIdentityAgent=none", "-oProxyCommand=none", "-oConnectTimeout=5", "-i", clientKey}
	scp := exec.CommandContext(ctx, "scp", append(scpArgs, upload, identity.SSHUsername+"@127.0.0.1:/via-gateway-sftp.dat")...)
	scp.Env = append(os.Environ(), "SSH_AUTH_SOCK=")
	if out, err := scp.CombinedOutput(); err != nil {
		t.Fatalf("scp through the gateway: %v %s", err, secure.Digest(out))
	}
	if !bytes.Equal(direct("/via-gateway-sftp.dat"), payload) {
		t.Fatal("SFTP bytes differ after crossing the gateway")
	}
	wrongKnown := filepath.Join(private, "known_hosts_edge")
	edgeHostKey := filepath.Join(private, "impostor.key")
	if out, err := exec.CommandContext(ctx, "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", edgeHostKey).CombinedOutput(); err != nil {
		t.Fatal(err, string(out))
	}
	impostor, _ := os.ReadFile(edgeHostKey + ".pub")
	if err = os.WriteFile(wrongKnown, append([]byte("[127.0.0.1]:"+sftpPort+" "), impostor...), 0o600); err != nil {
		t.Fatal(err)
	}
	strict := append([]string{}, scpArgs...)
	for i, a := range strict {
		if a == "-oUserKnownHostsFile="+known {
			strict[i] = "-oUserKnownHostsFile=" + wrongKnown
		}
	}
	if err = exec.CommandContext(ctx, "scp", append(strict, upload, identity.SSHUsername+"@127.0.0.1:/never.dat")...).Run(); err == nil {
		t.Fatal("scp accepted a host key other than the internal server's")
	}

	// Losing the link stops traffic at once; the gateway does not buffer or
	// accept on its behalf. A restarted link restores service.
	if err = link.cmd.Process.Signal(syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	<-link.done
	time.Sleep(300 * time.Millisecond)
	if err = put("/while-link-down.dat"); err == nil {
		t.Fatal("an upload crossed with no link")
	}
	if body, code := health("/readyz"); code != "503" || !strings.Contains(body, `"reason":"no_link"`) {
		t.Fatalf("edge readiness with no link: %s %s", code, body)
	}
	exchangeAPIRequest(t, https, "GET", "/v1/tenants/"+scope.Tenant+"/partners/"+scope.Partner+"/namespace/stat?path=/while-link-down.dat", nil,
		map[string]string{"Authorization": "Bearer " + token}, nil, 404)
	link = launch(linkDir, "gateway-link", "link.json")
	for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(200 * time.Millisecond) {
		if err = put("/after-link-restart.dat"); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("no recovery after the link restarted", err)
		}
	}
	if body, code := health("/readyz"); code != "200" {
		t.Fatalf("edge readiness after the link returned: %s %s", code, body)
	}
	metrics, _ := health("/metrics")
	for _, want := range []string{`freightctl_gateway_sessions_total{route="https",outcome="closed"}`, `freightctl_gateway_sessions_total{route="sftp",outcome="closed"}`,
		`freightctl_gateway_refusals_total{route="https",reason="no_link"}`, "freightctl_gateway_idle_links "} {
		if !strings.Contains(metrics, want) {
			t.Fatalf("edge metrics lack %s: %s", want, metrics)
		}
	}
	if strings.Contains(metrics, apiAddress) || strings.Contains(metrics, "127.0.0.1") {
		t.Fatal("the edge metrics name an address")
	}

	// Both identities rotate while a slow download crosses the gateway, each
	// process told by SIGHUP (docs/gateway.md, "Rotate identities without a
	// restart"): the edge pins the new link identity beside the old; the
	// link presents its new identity and pins the new edge identity beside
	// the old; the edge presents its new identity and retires the old link
	// pin; the link retires the old edge pin. The download finishes intact,
	// new sessions cross afterwards, a reload that would change a route is
	// refused, and a link still presenting the retired identity is refused.
	edge2Pin, link2Pin := pin(edgeDir, "edge-2"), pin(linkDir, "link-2")
	edgeConfig := func(identity string, routes []map[string]any, pins ...string) map[string]any {
		return map[string]any{"link_listen": linkPort, "health_listen": healthAddress, "link_fingerprints": pins, "pair_timeout_seconds": 2, "routes": routes,
			"identity": map[string]string{"cert": filepath.Join(edgeDir, identity+".crt"), "key": filepath.Join(edgeDir, identity+".key")}}
	}
	edgeRoutes := []map[string]any{{"name": "https", "listen": httpsRoute}, {"name": "sftp", "listen": sftpRoute, "max_sessions": 2}}
	linkConfig := func(identity string, pins ...string) map[string]any {
		return map[string]any{"gateway": linkPort, "gateway_fingerprints": pins, "idle_links": 2,
			"identity": map[string]string{"cert": filepath.Join(linkDir, identity+".crt"), "key": filepath.Join(linkDir, identity+".key")},
			"routes":   []map[string]string{{"name": "https", "target": apiAddress}, {"name": "sftp", "target": sshListener.Addr().String()}}}
	}
	logged := func(p *proc, event string, n int) {
		t.Helper()
		for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(50 * time.Millisecond) {
			data, _ := os.ReadFile(p.log)
			if bytes.Count(data, []byte(`"event":"`+event+`"`)) >= n {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("%s did not log %s %d times", filepath.Base(p.log), event, n)
			}
		}
	}
	hangup := func(p *proc, path string, config map[string]any, event string, n int) {
		t.Helper()
		writeJSON(path, config)
		if err := p.cmd.Process.Signal(syscall.SIGHUP); err != nil {
			t.Fatal(err)
		}
		logged(p, event, n)
	}
	slowOut := filepath.Join(private, "slow-download.dat")
	slow := exec.CommandContext(ctx, "curl", "--silent", "--show-error", "--fail", "--max-time", "60", "--limit-rate", "100k", "--cacert", caPath, "-H", "@"+headerFile,
		"-o", slowOut, base+"/namespace/file?path=/via-gateway-https.dat")
	if err = slow.Start(); err != nil {
		t.Fatal(err)
	}
	slowDone := make(chan error, 1)
	go func() { slowDone <- slow.Wait() }()
	time.Sleep(500 * time.Millisecond) // the download is under way
	hangup(edge, filepath.Join(edgeDir, "gateway.json"), edgeConfig("edge", edgeRoutes, linkPin, link2Pin), "edge_reloaded", 1)
	hangup(link, filepath.Join(linkDir, "link.json"), linkConfig("link-2", edgePin, edge2Pin), "link_reloaded", 1)
	hangup(edge, filepath.Join(edgeDir, "gateway.json"), edgeConfig("edge-2", edgeRoutes, link2Pin), "edge_reloaded", 2)
	hangup(link, filepath.Join(linkDir, "link.json"), linkConfig("link-2", edge2Pin), "link_reloaded", 2)
	select {
	case err = <-slowDone:
		t.Fatal("the slow download ended before the rotation finished", err)
	default:
	}
	if err = <-slowDone; err != nil {
		t.Fatal("the download running through the rotation failed", err)
	}
	if got, err := os.ReadFile(slowOut); err != nil || !bytes.Equal(got, payload) {
		t.Fatal("the download running through the rotation differs", err)
	}
	for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(200 * time.Millisecond) {
		if err = put("/after-rotation.dat"); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("no new session after the rotation", err)
		}
	}
	if !bytes.Equal(direct("/after-rotation.dat"), payload) {
		t.Fatal("bytes after the rotation differ")
	}
	changedRoutes := append(append([]map[string]any{}, edgeRoutes...), map[string]any{"name": "extra", "listen": free()})
	hangup(edge, filepath.Join(edgeDir, "gateway.json"), edgeConfig("edge-2", changedRoutes, link2Pin), "reload_refused", 1)
	if data, _ := os.ReadFile(edge.log); !bytes.Contains(data, []byte(`"reason":"restart_needed"`)) {
		t.Fatal("the refused reload does not say a restart is needed")
	}
	writeJSON(filepath.Join(edgeDir, "gateway.json"), edgeConfig("edge-2", edgeRoutes, link2Pin))
	writeJSON(filepath.Join(linkDir, "retired.json"), linkConfig("link", edge2Pin))
	retired := launch(linkDir, "gateway-link", "retired.json")
	for deadline := time.Now().Add(15 * time.Second); ; time.Sleep(100 * time.Millisecond) {
		data, _ := os.ReadFile(retired.log)
		if bytes.Contains(data, []byte(`"event":"link_dropped"`)) || bytes.Contains(data, []byte(`"event":"link_connect_failed"`)) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("a link presenting the retired identity was not refused")
		}
	}
	retired.cmd.Process.Kill()
	<-retired.done
	if err = put("/after-retired-link.dat"); err != nil {
		t.Fatal("the current link stopped serving", err)
	}
	// The procedure ends by removing the retired identity's files.
	for _, f := range []string{"edge.crt", "edge.key"} {
		if err = os.Remove(filepath.Join(edgeDir, f)); err != nil {
			t.Fatal(err)
		}
	}

	// The gateway stops cleanly on SIGTERM.
	if err = edge.cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	select {
	case err = <-edge.done:
		if err != nil {
			t.Fatal("gateway did not stop cleanly", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("gateway ignored SIGTERM")
	}

	// The perimeter folder holds exactly its identity (rotated) and its
	// configuration, and none of them names an internal service or holds a
	// server key or credential.
	entries, err := os.ReadDir(edgeDir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
		data, err := os.ReadFile(filepath.Join(edgeDir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		for _, secret := range [][]byte{[]byte(apiAddress), []byte(sshListener.Addr().String()), []byte(token), hostWire[:40], payload[:64]} {
			if bytes.Contains(data, secret) {
				t.Fatalf("%s holds internal or client data", e.Name())
			}
		}
	}
	if strings.Join(names, ",") != "edge-2.crt,edge-2.key,gateway.json" {
		t.Fatalf("perimeter folder changed: %v", names)
	}
	edgeLog, err := os.ReadFile(edge.log)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(edgeLog, []byte(token)) || bytes.Contains(edgeLog, payload[:64]) || bytes.Contains(edgeLog, []byte(apiAddress)) {
		t.Fatal("the gateway log holds a credential, payload or internal address")
	}
	for _, want := range []string{`"event":"session_ended","route":"https"`, `"event":"session_ended","route":"sftp"`, `"reason":"no_link"`} {
		if !bytes.Contains(edgeLog, []byte(want)) {
			t.Fatalf("gateway log lacks %s", want)
		}
	}
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		t.Fatal("journey exceeded its budget")
	}
}

func itoa(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}

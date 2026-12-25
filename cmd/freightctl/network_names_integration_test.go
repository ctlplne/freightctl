//go:build integration && networkpeer && (linux || darwin)

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/delivery"
	"github.com/ctlplne/freightctl/internal/store"
)

// The pinned small image is the machine that freightctl's worker runs on, and
// with Alpine's own OpenSSH package the partner's server.
const networkHostImage = "alpine@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf"

const partnerName = "sftp.partner.example"

// partnerNet is a network of containers in which servers are found by name,
// as in the world outside: Docker answers DNS there, and nothing in it is
// this machine. Its addresses are private ones.
type partnerNet struct {
	t       *testing.T
	ctx     context.Context
	dir, id string
}

func (p *partnerNet) docker(args ...string) string {
	p.t.Helper()
	var stderr bytes.Buffer
	c := exec.CommandContext(p.ctx, "docker", args...)
	c.Stderr = &stderr
	out, err := c.Output()
	if err != nil {
		p.t.Fatalf("docker %s: %v %.2000s", strings.Join(args[:min(4, len(args))], " "), err, stderr.String())
	}
	return strings.TrimSpace(string(out))
}

func (p *partnerNet) network(name string) (full, subnet string) {
	p.t.Helper()
	full = "freightctl-" + name + "-" + p.id
	p.docker("network", "create", full)
	p.t.Cleanup(func() { _ = exec.Command("docker", "network", "rm", full).Run() })
	return full, p.docker("network", "inspect", "--format", "{{(index .IPAM.Config 0).Subnet}}", full)
}

func (p *partnerNet) run(name string, args ...string) string {
	p.t.Helper()
	full := "freightctl-" + name + "-" + p.id
	p.docker(append([]string{"run", "--detach", "--name", full, "--memory", "256m", "--cpus", "1"}, args...)...)
	p.t.Cleanup(func() {
		if p.t.Failed() {
			said, _ := exec.Command("docker", "logs", "--tail", "40", full).CombinedOutput()
			p.t.Logf("%s:\n%s", full, said)
		}
		_ = exec.Command("docker", "rm", "--force", "--volumes", full).Run()
	})
	return full
}

func (p *partnerNet) said(container string) string {
	p.t.Helper()
	out, err := exec.CommandContext(p.ctx, "docker", "logs", container).CombinedOutput()
	if err != nil {
		p.t.Fatal(err)
	}
	return string(out)
}

func (p *partnerNet) await(what string, ready func() bool) {
	p.t.Helper()
	for deadline := time.Now().Add(90 * time.Second); !ready(); time.Sleep(300 * time.Millisecond) {
		if time.Now().After(deadline) || p.ctx.Err() != nil {
			p.t.Fatal("never happened: ", what)
		}
	}
}

// sshServer is stock OpenSSH with a host key of its own, reachable in one
// network as the partner's server.
func (p *partnerNet) sshServer(name, network, clientPublic string) (container, hostPublic string) {
	p.t.Helper()
	dir := filepath.Join(p.dir, name)
	if err := os.Mkdir(dir, 0o700); err != nil {
		p.t.Fatal(err)
	}
	if out, err := exec.CommandContext(p.ctx, "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", name, "-f", filepath.Join(dir, "host")).CombinedOutput(); err != nil {
		p.t.Fatalf("ssh-keygen: %v %s", err, out)
	}
	key, err := os.ReadFile(clientPublic)
	if err != nil {
		p.t.Fatal(err)
	}
	for file, content := range map[string]string{"authorized_keys": "restrict " + string(key), "sshd_config": `Port 22
HostKey /etc/partner/host
AuthorizedKeysFile /etc/partner/authorized_keys
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin no
AllowUsers partner
PidFile none
LogLevel VERBOSE
Subsystem sftp internal-sftp
`} {
		if err = os.WriteFile(filepath.Join(dir, file), []byte(content), 0o600); err != nil {
			p.t.Fatal(err)
		}
	}
	container = p.run(name, "--network", network, "--network-alias", partnerName, "--volume", dir+":/from:ro", networkHostImage, "sh", "-euc", `
apk add --no-cache openssh-server >/dev/null
adduser -D partner && passwd -u partner >/dev/null 2>&1 || echo "partner:$(head -c 24 /dev/urandom | base64)" | chpasswd >/dev/null 2>&1
install -d -m 755 /etc/partner && install -m 600 /from/host /etc/partner/host && install -m 644 /from/authorized_keys /etc/partner/authorized_keys
install -d -o partner -m 700 /inbox
/usr/sbin/sshd -V 2>&1 || true
exec /usr/sbin/sshd -D -e -f /from/sshd_config`)
	p.await(name+" listens", func() bool { return strings.Contains(p.said(container), "Server listening on") })
	return container, filepath.Join(dir, "host.pub")
}

// A partner is known by a DNS name, as partners are, and its server stands
// where no loopback address leads. Until the operator allows that network
// nothing is sent there; then the file arrives, exactly. When the name comes
// to mean another machine outside the network nothing is sent either, and
// inside it the pinned host key decides.
func TestDeliveriesReachServersByNameWithinTheOperatorsRules(t *testing.T) {
	adminRef, runtimeRef := os.Getenv("FREIGHTCTL_TEST_ADMIN_FILE"), os.Getenv("FREIGHTCTL_TEST_RUNTIME_FILE")
	if adminRef == "" || runtimeRef == "" {
		t.Fatal("real PostgreSQL references are required")
	}
	for _, tool := range []string{"docker", "ssh-keygen"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Fatal(tool, "is required")
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Minute)
	defer cancel()
	base, err := filepath.Abs(filepath.Join("..", "..", ".private"))
	if err != nil {
		t.Fatal(err)
	}
	dir, err := os.MkdirTemp(base, "freightctl-networks-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if !t.Failed() {
			_ = os.RemoveAll(dir)
		}
	})
	p := &partnerNet{t: t, ctx: ctx, dir: dir, id: secure.NewID()[:8]}
	// The rules count for a whole installation, so this one has a database of
	// its own.
	in := cleanExitInstallation(t, ctx, adminRef, runtimeRef, dir, "named")
	binary := filepath.Join(dir, "freightctl")
	build := exec.CommandContext(ctx, "sh", "scripts/go.sh", "build", "-o", binary, "./cmd/freightctl")
	build.Dir = filepath.Join("..", "..")
	build.Env = append(os.Environ(), "GOOS=linux", "GOARCH="+runtime.GOARCH, "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("the worker's program: %v %s", err, out)
	}
	partner, subnet := p.network("partner")
	elsewhere, outside := p.network("elsewhere")

	// The worker reaches PostgreSQL through this machine, or as a neighbour
	// where PostgreSQL is a container itself.
	raw, err := os.ReadFile(in.runtimeDSN)
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(string(raw))
	if err != nil {
		t.Fatal("invalid database reference")
	}
	database := os.Getenv("FREIGHTCTL_TEST_POSTGRES_CONTAINER")
	if database == "" {
		u.Host = net.JoinHostPort("host.docker.internal", u.Port())
	} else {
		u.Host = "freightctl-database:5432"
		for _, network := range []string{partner, elsewhere} {
			p.docker("network", "connect", "--alias", "freightctl-database", network, database)
			t.Cleanup(func() { _ = exec.Command("docker", "network", "disconnect", network, database).Run() })
		}
	}
	workerDSN := filepath.Join(dir, "worker.dsn")
	if err = os.WriteFile(workerDSN, []byte(u.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	inNetwork := func(network string, args ...string) (string, error) {
		t.Helper()
		var stdout, stderr bytes.Buffer
		c := exec.CommandContext(ctx, "docker", append([]string{"run", "--rm", "--network", network, "--add-host", "host.docker.internal:host-gateway", "--memory", "256m", "--cpus", "1",
			"--user", fmt.Sprintf("%d:%d", os.Getuid(), os.Getgid()), "--read-only", "--tmpfs", "/tmp", "--cap-drop", "ALL", "--volume", dir + ":" + dir, networkHostImage}, args...)...)
		c.Stdout, c.Stderr = &stdout, &stderr
		if err := c.Run(); err != nil {
			return stdout.String(), fmt.Errorf("%w: %.2000s", err, stderr.String())
		}
		return stdout.String(), nil
	}

	client := filepath.Join(dir, "client")
	if out, err := exec.CommandContext(ctx, "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "freightctl", "-f", client).CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen: %v %s", err, out)
	}
	server, hostPublic := p.sshServer("sshd", partner, client+".pub")
	engine := &delivery.Service{Custody: in.custody}
	content := []byte("account;amount\n0001;10.00\n")
	file, _, err := in.custody.Accept(ctx, in.scope, "named-source", int64(len(content)), secure.Digest(content), bytes.NewReader(content))
	if err != nil {
		t.Fatal(err)
	}
	queue := func(address, name string) *store.Delivery {
		t.Helper()
		created, err := engine.Create(ctx, in.scope, "create-"+name, delivery.Request{FileID: file.ID, Address: address, User: "partner", Directory: "/inbox", Filename: name,
			HostPublicFile: hostPublic, KeyFile: client, KeyPublicFile: client + ".pub"})
		if err != nil {
			t.Fatal(name, err)
		}
		approved, err := engine.Command(ctx, in.scope, created.Delivery.ID, "approve-"+name, "approve", created.Delivery.DefinitionHash, created.Delivery.Revision)
		if err != nil {
			t.Fatal(name, err)
		}
		return approved.Delivery
	}
	// work lets the worker's machine make the next attempt when it is due.
	work := func(network string, d *store.Delivery, state, code string) {
		t.Helper()
		now, err := engine.Status(ctx, in.scope, d.ID)
		if err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Until(now.NextAt.Add(200 * time.Millisecond)))
		out, err := inNetwork(network, binary, "delivery-work", "--dsn-file", workerDSN, "--storage", in.storage, "--token-file", in.token, "--tenant", in.scope.Tenant, "--partner", in.scope.Partner, "--delivery-id", d.ID)
		if err != nil {
			t.Fatal(state, code, err)
		}
		now = &store.Delivery{}
		var observed struct {
			Code string `json:"code"`
		}
		if json.Unmarshal([]byte(out), now) != nil || json.Unmarshal(now.Observation, &observed) != nil || now.State != state || observed.Code != code {
			t.Fatalf("the delivery is %s with %s, want %s with %s", now.State, now.Observation, state, code)
		}
	}
	networks := func(args ...string) string {
		t.Helper()
		var buffer bytes.Buffer
		if err := runNetworks(ctx, append([]string{"--admin-dsn-file", in.adminDSN}, args...), &buffer, io.Discard); err != nil {
			t.Fatal(args, err)
		}
		return buffer.String()
	}
	rulesFile := filepath.Join(dir, "rules.json")
	allow := func(revision int, list ...map[string]any) {
		t.Helper()
		wire, _ := json.Marshal(map[string]any{"schema": "freightctl-networks/v1", "allow": list})
		if err := os.WriteFile(rulesFile, wire, 0o600); err != nil {
			t.Fatal(err)
		}
		networks("--set", rulesFile, "--expected-revision", fmt.Sprint(revision))
	}
	contacted := func(container string) int { return strings.Count(p.said(container), "Connection from") }

	// 1. The standard rules know the Internet and this machine only.
	first := queue(partnerName+":22", "first.csv")
	work(partner, first, "retry", "network_not_allowed")
	work(partner, queue("gone.partner.example:22", "gone.csv"), "retry", "receiver_name_unknown")
	if n := contacted(server); n != 0 {
		t.Fatalf("the partner's server was contacted %d times against the rules", n)
	}
	// 2. The operator allows the partner's network, on SSH's port, for this
	// tenant, and sees from the worker's machine where the name leads.
	allow(0, map[string]any{"network": subnet, "ports": []string{"22"}, "tenants": []string{in.scope.Tenant}})
	said, err := inNetwork(partner, binary, "networks", "--admin-dsn-file", workerDSN, "--check", partnerName+":22", "--tenant", in.scope.Tenant)
	var check networkCheck
	if err != nil || json.Unmarshal([]byte(said), &check) != nil || !check.Allowed || check.Revision != 1 || len(check.LeadsTo) != 1 || check.LeadsTo[0].Class != "a private network" {
		t.Fatal("where the name leads", err, said)
	}
	work(partner, first, "succeeded", "remote_file_integrity_observed")
	if got := strings.Fields(p.docker("exec", server, "sha256sum", "/inbox/"+first.ID+"-first.csv")); len(got) != 2 || got[0] != secure.Digest(content) {
		t.Fatal("the partner holds something else", got)
	}
	if contacted(server) == 0 {
		t.Fatal("the count of connections proves nothing")
	}
	// 3. In another network the same name leads to another machine. The rules
	// do not know that network, so it never hears of the file.
	impostor, _ := p.sshServer("impostor", elsewhere, client+".pub")
	second := queue(partnerName+":22", "second.csv")
	work(elsewhere, second, "retry", "network_not_allowed")
	if n := contacted(impostor); n != 0 {
		t.Fatalf("the machine the name was turned to was contacted %d times", n)
	}
	// 4. Even in an allowed network it is refused, by its host key.
	allow(1, map[string]any{"network": subnet, "ports": []string{"22"}}, map[string]any{"network": outside})
	work(elsewhere, second, "retry", "receiver_host_key_changed")
	if got := p.docker("exec", impostor, "ls", "/inbox"); got != "" {
		t.Fatal("the other machine received", got)
	}
	work(partner, second, "succeeded", "remote_file_integrity_observed")

	// 5. FTPS needs a second connection for its data, to the machine that the
	// name led to. Stock SFTPGo serves it on ports of its own.
	ftps := p.ftpsServer(partner)
	client2 := filepath.Join(dir, "ftpsclient.test")
	compile := exec.CommandContext(ctx, "sh", "scripts/go.sh", "test", "-c", "-tags", "networkpeer", "-o", client2, "./internal/ftpsclient")
	compile.Dir, compile.Env = filepath.Join("..", ".."), build.Env
	if out, err := compile.CombinedOutput(); err != nil {
		t.Fatalf("the FTPS client's test: %v %s", err, out)
	}
	out, err := inNetwork(partner, "env", "FREIGHTCTL_TEST_FTPS="+ftps, "FREIGHTCTL_TEST_SUBNET="+subnet, client2, "-test.v", "-test.run", "^TestStockFTPSServerByNameWithinTheRules$")
	if err != nil || !strings.Contains(out, "--- PASS: TestStockFTPSServerByNameWithinTheRules") {
		t.Fatalf("FTPS by name: %v\n%s", err, out)
	}
	t.Logf("%s led to a private address in %s: refused by the standard rules, delivered to once allowed, refused where the name led elsewhere, by its host key where that was allowed too; FTPS with data ports reached the same way", partnerName, subnet)
}

// ftpsServer is stock SFTPGo with explicit FTPS as ftps.partner.example, one
// account and a certificate for that name. It returns the directory that
// describes it.
func (p *partnerNet) ftpsServer(network string) string {
	p.t.Helper()
	dir := filepath.Join(p.dir, "ftps")
	if err := os.Mkdir(dir, 0o700); err != nil {
		p.t.Fatal(err)
	}
	openssl := func(args ...string) {
		p.t.Helper()
		c := exec.CommandContext(p.ctx, "openssl", args...)
		c.Dir = dir
		if out, err := c.CombinedOutput(); err != nil {
			p.t.Fatalf("openssl %s: %v %s", args[0], err, out)
		}
	}
	openssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", "ca.key", "-out", "ca.pem", "-days", "2", "-subj", "/CN=partner test CA", "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign")
	openssl("req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", "server.key", "-out", "server.csr", "-subj", "/CN=ftps.partner.example")
	if err := os.WriteFile(filepath.Join(dir, "server.ext"), []byte("subjectAltName=DNS:ftps.partner.example\nextendedKeyUsage=serverAuth\n"), 0o600); err != nil {
		p.t.Fatal(err)
	}
	openssl("x509", "-req", "-in", "server.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial", "-days", "2", "-extfile", "server.ext", "-out", "server.pem")
	password, admin := secure.NewID(), secure.NewID()
	if err := os.WriteFile(filepath.Join(dir, "password"), []byte(password), 0o600); err != nil {
		p.t.Fatal(err)
	}
	// The server runs as a user of its own, who may not read our files.
	served := filepath.Join(p.dir, "ftps-served")
	if err := os.Mkdir(served, 0o755); err != nil {
		p.t.Fatal(err)
	}
	for _, name := range []string{"server.pem", "server.key"} {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err == nil {
			err = os.WriteFile(filepath.Join(served, name), data, 0o644)
		}
		if err == nil {
			err = os.Chmod(filepath.Join(served, name), 0o644)
		}
		if err != nil {
			p.t.Fatal(err)
		}
	}
	if err := os.Chmod(served, 0o755); err != nil {
		p.t.Fatal(err)
	}
	container := p.run("ftps", "--network", network, "--network-alias", "ftps.partner.example", "--publish", "127.0.0.1::8080", "--volume", served+":/tls:ro",
		"--env", "SFTPGO_DATA_PROVIDER__CREATE_DEFAULT_ADMIN=true", "--env", "SFTPGO_DEFAULT_ADMIN_USERNAME=admin", "--env", "SFTPGO_DEFAULT_ADMIN_PASSWORD="+admin,
		"--env", "SFTPGO_FTPD__BINDINGS__0__PORT=2121", "--env", "SFTPGO_FTPD__BINDINGS__0__TLS_MODE=1", "--env", "SFTPGO_FTPD__CERTIFICATE_FILE=/tls/server.pem", "--env", "SFTPGO_FTPD__CERTIFICATE_KEY_FILE=/tls/server.key",
		"--env", "SFTPGO_FTPD__PASSIVE_PORT_RANGE__START=50000", "--env", "SFTPGO_FTPD__PASSIVE_PORT_RANGE__END=50020", sftpgoNetworkImage)
	api := "http://" + strings.Split(p.docker("port", container, "8080/tcp"), "\n")[0] + "/api/v2"
	call := func(method, path string, auth func(*http.Request), body []byte) (int, []byte) {
		r, _ := http.NewRequestWithContext(p.ctx, method, api+path, bytes.NewReader(body))
		auth(r)
		r.Header.Set("Content-Type", "application/json")
		response, err := http.DefaultClient.Do(r)
		if err != nil {
			return 0, nil
		}
		defer response.Body.Close()
		data, _ := io.ReadAll(io.LimitReader(response.Body, 1<<20))
		return response.StatusCode, data
	}
	var token struct {
		Access string `json:"access_token"`
	}
	p.await("SFTPGo answers", func() bool {
		status, data := call("GET", "/token", func(r *http.Request) { r.SetBasicAuth("admin", admin) }, nil)
		return status == 200 && json.Unmarshal(data, &token) == nil && token.Access != ""
	})
	user, _ := json.Marshal(map[string]any{"username": "freightctl", "password": password, "status": 1, "permissions": map[string][]string{"/": {"*"}}, "home_dir": "/srv/sftpgo/data/freightctl"})
	if status, data := call("POST", "/users", func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+token.Access) }, user); status != 201 {
		p.t.Fatalf("SFTPGo's account: %d %s", status, data)
	}
	return dir
}

const sftpgoNetworkImage = "drakkan/sftpgo:v2.7.6-alpine@sha256:484f430b2115ec8e015644b1a5e54a5f5b8568f883cb5146e9043885f691d8f7"

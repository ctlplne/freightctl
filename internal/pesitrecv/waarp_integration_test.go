//go:build integration && pesitpeer && (linux || darwin)

package pesitrecv_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"math/rand/v2"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/pesit"
	"github.com/ctlplne/freightctl/internal/pesitrecv"
	"github.com/ctlplne/freightctl/internal/protectedfs"
	"github.com/ctlplne/freightctl/internal/store"
)

const waarpPeerImage = "freightctl-pesit-peer:waarp-0.18.0"

func docker(ctx context.Context, stdin []byte, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, "docker", args...)
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func protectedFile(t *testing.T, path string, data []byte) {
	t.Helper()
	f, err := protectedfs.CreateExclusive(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.Write(data); err != nil {
		t.Fatal(err)
	}
	if err = f.Close(); err != nil {
		t.Fatal(err)
	}
}

type fixture struct {
	dir                string
	db                 *store.Store
	service            *custody.Service
	scope, writerScope store.Scope
}

func newFixture(t *testing.T, ctx context.Context, maxFile int64) *fixture {
	t.Helper()
	adminRef, runtimeRef := os.Getenv("FREIGHTCTL_TEST_ADMIN_FILE"), os.Getenv("FREIGHTCTL_TEST_RUNTIME_FILE")
	if adminRef == "" || runtimeRef == "" {
		t.Fatal("task-owned PostgreSQL is required")
	}
	dir := filepath.Join(t.TempDir(), "freightctl-pesit-receive")
	if f, err := protectedfs.CreateDirectoryExclusive(dir); err != nil {
		t.Fatal(err)
	} else if err = f.Close(); err != nil {
		t.Fatal(err)
	}
	token := func(name string) (string, string) {
		value := strings.ReplaceAll(secure.NewID()+secure.NewID(), "-", "")
		path := filepath.Join(dir, name+".token")
		protectedFile(t, path, []byte(value))
		return path, secure.Digest([]byte(value))
	}
	adminToken, adminHash := token("admin")
	_, writerHash := token("writer")
	fx := &fixture{dir: dir}
	fx.scope = store.Scope{Tenant: secure.NewID(), Partner: secure.NewID(), TokenHash: adminHash}
	fx.writerScope = store.Scope{Tenant: fx.scope.Tenant, Partner: fx.scope.Partner, TokenHash: writerHash}
	if err := store.Provision(ctx, adminRef, fx.scope.Tenant, fx.scope.Partner, adminToken); err != nil {
		t.Fatal(err)
	}
	var err error
	if fx.db, err = store.Open(ctx, runtimeRef); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(fx.db.Pool.Close)
	if _, err = fx.db.ChangeAccount(ctx, fx.scope, "pesit-inbound-writer", store.AccountCommand{Operation: "create", ID: secure.NewID(), CredentialHash: writerHash,
		Policy: &store.AccountPolicy{Label: "PeSIT inbound actor", Root: "/", Permissions: []string{"read", "write"}}}); err != nil {
		t.Fatal(err)
	}
	disk, err := custody.Open(filepath.Join(dir, "storage"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { disk.Close() })
	fx.service = &custody.Service{DB: fx.db, Disk: disk, MaxFile: maxFile, MaxStored: 16 * maxFile, NamespaceMaxEntries: 100}
	for _, p := range []string{"/inbound", "/inbound/waarp"} {
		if _, err = fx.service.PathCommand(ctx, fx.writerScope, "mkdir"+strings.ReplaceAll(p, "/", "-"), store.PathCommand{Operation: "mkdir", Path: p}); err != nil {
			t.Fatal(err)
		}
	}
	return fx
}

func (fx *fixture) records(t *testing.T, ctx context.Context) []store.PeSITInbound {
	t.Helper()
	x, err := fx.db.Begin(ctx, fx.writerScope)
	if err != nil {
		t.Fatal(err)
	}
	defer x.Tx.Rollback(ctx)
	rows, err := x.Tx.Query(ctx, `SELECT evidence FROM pesit_inbound_files ORDER BY evidence->'binding'->>'file_name'`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []store.PeSITInbound
	for rows.Next() {
		var raw []byte
		var r store.PeSITInbound
		if err = rows.Scan(&raw); err != nil {
			t.Fatal(err)
		}
		if err = json.Unmarshal(raw, &r); err != nil {
			t.Fatal(err)
		}
		out = append(out, r)
	}
	return out
}

func (fx *fixture) stored(t *testing.T, ctx context.Context, id string) []byte {
	t.Helper()
	_, file, err := fx.service.Download(ctx, fx.scope, id)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	data, err := io.ReadAll(file)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// TestPeSITReceiveFromStockWaarp: stock Waarp Gateway 0.18.0, as a
// PeSIT-TLS requester ("hors SIT", version E) trusting exactly
// freightctl's certificate, writes two binary files to serve-pesit over
// TLS 1.3; freightctl keeps their exact bytes, records each transfer once
// and answers ACK(TRANS.END) 0 only after acceptance, which Waarp reports
// as DONE. Then a wrong password and a second file under a name already
// taken are refused, and Waarp reports those transfers as errors.
func TestPeSITReceiveFromStockWaarp(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Minute)
	defer cancel()
	if _, err := exec.LookPath("docker"); err != nil {
		t.Fatal("docker is required for the Waarp peer")
	}
	fx := newFixture(t, ctx, 64<<20)
	dir := fx.dir
	ssl := func(args ...string) {
		t.Helper()
		cmd := exec.Command("openssl", args...)
		cmd.Dir = dir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("openssl %v: %v %s", args, err, out)
		}
	}
	ssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-noenc", "-days", "1", "-subj", "/CN=freightctl.test",
		"-addext", "subjectAltName=DNS:freightctl.test", "-addext", "extendedKeyUsage=serverAuth", "-keyout", "tls.key", "-out", "tls.pem")
	if err := os.Chmod(filepath.Join(dir, "tls.key"), 0o600); err != nil {
		t.Fatal(err)
	}
	certPEM, err := os.ReadFile(filepath.Join(dir, "tls.pem"))
	if err != nil {
		t.Fatal(err)
	}

	id := secure.NewID()[:8]
	network := "freightctl-pesit-" + id
	if out, err := docker(ctx, nil, "network", "create", network); err != nil {
		t.Fatal(out, err)
	}
	t.Cleanup(func() { docker(context.Background(), nil, "network", "rm", network) })
	host, addHost := "127.0.0.1", "freightctl.test:host-gateway"
	if runtime.GOOS == "linux" {
		gw, err := docker(ctx, nil, "network", "inspect", "-f", "{{(index .IPAM.Config 0).Gateway}}", network)
		if err != nil {
			t.Fatal(gw, err)
		}
		host = strings.TrimSpace(gw)
		addHost = "freightctl.test:" + host
	}
	tcp, err := net.Listen("tcp", host+":0")
	if err != nil {
		t.Fatal(err)
	}
	listener, err := secure.NewPeSITListener(tcp, filepath.Join(dir, "tls.pem"), filepath.Join(dir, "tls.key"))
	if err != nil {
		t.Fatal(err)
	}
	const login, password = "WAARPC", "Pw.4711x"
	srv, err := pesitrecv.New(ctx, fx.service, fx.writerScope, pesitrecv.Config{Schema: 1, ServerID: "FREIGHTCTL",
		Partners: []pesitrecv.Partner{{RequesterID: login, Password: secure.Digest([]byte(password)), Directory: "/inbound/waarp"}}})
	if err != nil {
		t.Fatal(err)
	}
	serving, stop := context.WithCancel(ctx)
	defer stop()
	go srv.Serve(serving, listener)
	port := tcp.Addr().(*net.TCPAddr).Port

	container := "freightctl-pesit-waarp-" + id
	if out, err := docker(ctx, nil, "run", "-d", "--name", container, "--network", network, "--add-host", addHost,
		"--memory", "512m", "--cpus", "1", "--pids-limit", "256", "--label", "freightctl.purpose=pesit-interoperability",
		"-e", "FREIGHTCTL_SERVER_ADDRESS=freightctl.test:"+strconv.Itoa(port), "-e", "FREIGHTCTL_SERVER_ID=FREIGHTCTL",
		"-e", "FREIGHTCTL_LOGIN="+login, "-e", "FREIGHTCTL_PASSWORD="+password,
		"-e", "FREIGHTCTL_BAD_LOGIN=WAARPX", "-e", "FREIGHTCTL_BAD_PASSWORD=wrongpw1",
		"-e", "FREIGHTCTL_TLS_CA_PEM="+string(certPEM), waarpPeerImage); err != nil {
		t.Fatal(out, err)
	}
	t.Cleanup(func() {
		if t.Failed() {
			logs, _ := docker(context.Background(), nil, "exec", container, "sh", "-c", "tail -60 log/gatewayd.log")
			t.Log("Waarp log:\n" + logs)
		}
		docker(context.Background(), nil, "rm", "-f", container)
	})
	cli := func(args ...string) string {
		t.Helper()
		out, err := docker(ctx, nil, append([]string{"exec", container, "bin/waarp-gateway", "-a", "http://admin:admin_password@127.0.0.1:8080"}, args...)...)
		if err != nil {
			t.Fatalf("waarp-gateway %v: %v %s", args, err, out)
		}
		return out
	}
	deadline := time.Now().Add(3 * time.Minute)
	for {
		out, _ := docker(ctx, nil, "exec", container, "sh", "-c", "grep -c 'has started' log/gatewayd.log")
		if strings.TrimSpace(out) == "1" {
			break
		}
		if time.Now().After(deadline) {
			logs, _ := docker(ctx, nil, "logs", "--tail", "40", container)
			t.Fatalf("Waarp did not start:\n%s", logs)
		}
		time.Sleep(time.Second)
	}
	put := func(name string, data []byte) {
		t.Helper()
		if out, err := docker(ctx, data, "exec", "-i", container, "sh", "-c", "cat > data/out/"+name); err != nil {
			t.Fatal(out, err)
		}
	}
	// send starts one transfer and waits for Waarp's verdict.
	send := func(file, account string) (string, string) {
		t.Helper()
		out := cli("transfer", "add", "-f", file, "-w", "send", "-p", "FREIGHTCTL", "-l", account, "-r", "default")
		i := strings.LastIndex(out, "ID: ")
		if i < 0 {
			t.Fatalf("no transfer id: %s", out)
		}
		tid := strings.TrimSpace(out[i+4:])
		end := time.Now().Add(5 * time.Minute)
		for {
			got := cli("transfer", "get", tid)
			for _, state := range []string{"[DONE]", "[ERROR]"} {
				if strings.Contains(got, state) {
					return state, got
				}
			}
			if time.Now().After(end) {
				t.Fatalf("transfer %s did not finish:\n%s", tid, got)
			}
			time.Sleep(time.Second)
		}
	}

	big := make([]byte, 3<<20+12345)
	rand.NewChaCha8([32]byte{4, 7, 1, 1}).Read(big)
	small := []byte("UNA:+.? 'UNB+UNOC:3+WAARPC+FREIGHTCTL+261217:1530+1'UNZ+1+1'")
	put("big.bin", big)
	put("small.edi", small)
	for _, f := range []string{"big.bin", "small.edi"} {
		if state, got := send(f, login); state != "[DONE]" {
			t.Fatalf("%s: %s", f, got)
		}
	}
	records := fx.records(t, ctx)
	if len(records) != 2 {
		t.Fatalf("records: %d", len(records))
	}
	for i, want := range [][]byte{big, small} {
		r := records[i]
		if r.Binding.RequesterID != login || r.Binding.ServerID != "FREIGHTCTL" || r.Binding.DataCode != 2 || r.Held ||
			r.File.Size != int64(len(want)) || r.Binding.Articles < 1 {
			t.Fatalf("record %d: %+v", i, r)
		}
		if got := fx.stored(t, ctx, r.File.ID); !bytes.Equal(got, want) {
			t.Fatalf("%s: stored bytes differ", r.Binding.FileName)
		}
		t.Logf("accepted %s: %d bytes in %d records (%s, up to %d bytes), transfer %d created %s, published at %s",
			r.Binding.FileName, r.File.Size, r.Binding.Articles, r.Binding.ArticleFormat, r.Binding.ArticleLength,
			r.Binding.TransferID, r.Binding.Created, r.Binding.Target)
	}

	// A wrong password gets nothing in.
	if state, got := send("small.edi", "WAARPX"); state != "[ERROR]" {
		t.Fatalf("wrong password: %s", got)
	} else {
		t.Logf("wrong password refused:\n%s", lines(got, "Error"))
	}
	// A second file under a name already published is refused before any
	// byte travels (ACK(CREATE) 2 204).
	put("small.edi", []byte("a different file under the same name"))
	if state, got := send("small.edi", login); state != "[ERROR]" || !strings.Contains(got, "failed to make transfer request") {
		t.Fatalf("second file under a taken name: %s", got)
	} else {
		t.Logf("second file under a taken name refused:\n%s", lines(got, "Error"))
	}
	if n := len(fx.records(t, ctx)); n != 2 {
		t.Fatalf("refused transfers were recorded: %d", n)
	}
}

func lines(s, prefix string) string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		if strings.Contains(l, prefix) {
			out = append(out, strings.TrimSpace(l))
		}
	}
	return strings.Join(out, "\n")
}

// cutListener ends the first connection it accepts where the server
// would acknowledge checkpoint cutAt (ACK(SYN), already durable): instead
// the server aborts the connection (ABORT 2 201, resources temporarily
// short), as a server stopping mid-transfer would. The requester, soon
// waiting for that acknowledgement, reads the ABORT and hangs up.
type cutListener struct {
	net.Listener
	cutAt    int
	accepted atomic.Int32
}

func (l *cutListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil || l.accepted.Add(1) != 1 {
		return c, err
	}
	return &cutConn{Conn: c, left: l.cutAt}, nil
}

type cutConn struct {
	net.Conn
	left int
	cut  atomic.Bool
}

// Write sees each network unit in clear (the TLS listener is inside).
func (c *cutConn) Write(p []byte) (int, error) {
	if c.cut.Load() {
		return 0, io.ErrClosedPipe
	}
	if len(p) >= 8 && p[4] == 0xC0 && p[5] == 0x38 {
		if c.left--; c.left == 0 {
			c.cut.Store(true)
			// ABORT: phase 40, type 25, the requester's id, this server's
			// id, diagnostic 2 201 coded without PI and length.
			abort := []byte{0, 9, 0, 9, 0x40, 0x25, p[6], 1, 2, 0, 201}
			c.Conn.Write(abort)
			go func() {
				c.Conn.SetReadDeadline(time.Now().Add(60 * time.Second))
				io.Copy(io.Discard, c.Conn)
				c.Conn.Close()
			}()
			return 0, io.ErrClosedPipe
		}
	}
	return c.Conn.Write(p)
}

// Read ends for the server at the cut; the drain owns the connection.
func (c *cutConn) Read(p []byte) (int, error) {
	if c.cut.Load() {
		return 0, io.ErrUnexpectedEOF
	}
	return c.Conn.Read(p)
}

func (c *cutConn) Close() error {
	if c.cut.Load() {
		return nil
	}
	return c.Conn.Close()
}

// TestPeSITReceiveResumesAStockWaarpTransferAfterACut: with restart on,
// freightctl syncs each checkpoint before acknowledging it. Stock Waarp
// Gateway 0.18.0 sends a 3 MiB file; the server aborts where checkpoint
// 15 (about 1 MiB) would be acknowledged;
// its operator resumes the transfer, freightctl answers the restarted
// CREATE with its last durable checkpoint, Waarp sends only the rest, and
// freightctl keeps the whole file once, byte for byte.
func TestPeSITReceiveResumesAStockWaarpTransferAfterACut(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Minute)
	defer cancel()
	fx := newFixture(t, ctx, 64<<20)
	dir := fx.dir
	ssl := func(args ...string) {
		t.Helper()
		cmd := exec.Command("openssl", args...)
		cmd.Dir = dir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("openssl %v: %v %s", args, err, out)
		}
	}
	ssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-noenc", "-days", "1", "-subj", "/CN=freightctl.test",
		"-addext", "subjectAltName=DNS:freightctl.test", "-addext", "extendedKeyUsage=serverAuth", "-keyout", "tls.key", "-out", "tls.pem")
	if err := os.Chmod(filepath.Join(dir, "tls.key"), 0o600); err != nil {
		t.Fatal(err)
	}
	certPEM, err := os.ReadFile(filepath.Join(dir, "tls.pem"))
	if err != nil {
		t.Fatal(err)
	}
	id := secure.NewID()[:8]
	network := "freightctl-pesit-" + id
	if out, err := docker(ctx, nil, "network", "create", network); err != nil {
		t.Fatal(out, err)
	}
	t.Cleanup(func() { docker(context.Background(), nil, "network", "rm", network) })
	host, addHost := "127.0.0.1", "freightctl.test:host-gateway"
	if runtime.GOOS == "linux" {
		gw, err := docker(ctx, nil, "network", "inspect", "-f", "{{(index .IPAM.Config 0).Gateway}}", network)
		if err != nil {
			t.Fatal(gw, err)
		}
		host = strings.TrimSpace(gw)
		addHost = "freightctl.test:" + host
	}
	tcp, err := net.Listen("tcp", host+":0")
	if err != nil {
		t.Fatal(err)
	}
	listener, err := secure.NewPeSITListener(tcp, filepath.Join(dir, "tls.pem"), filepath.Join(dir, "tls.key"))
	if err != nil {
		t.Fatal(err)
	}
	const login, password = "WAARPC", "Pw.4711x"
	srv, err := pesitrecv.New(ctx, fx.service, fx.writerScope, pesitrecv.Config{Schema: 1, ServerID: "FREIGHTCTL", Restart: true,
		Partners: []pesitrecv.Partner{{RequesterID: login, Password: secure.Digest([]byte(password)), Directory: "/inbound/waarp"}}})
	if err != nil {
		t.Fatal(err)
	}
	serving, stop := context.WithCancel(ctx)
	defer stop()
	cut := &cutListener{Listener: listener, cutAt: 15}
	go srv.Serve(serving, cut)
	port := tcp.Addr().(*net.TCPAddr).Port

	container := "freightctl-pesit-waarp-" + id
	if out, err := docker(ctx, nil, "run", "-d", "--name", container, "--network", network, "--add-host", addHost,
		"--memory", "512m", "--cpus", "1", "--pids-limit", "256", "--label", "freightctl.purpose=pesit-interoperability",
		"-e", "FREIGHTCTL_SERVER_ADDRESS=freightctl.test:"+strconv.Itoa(port), "-e", "FREIGHTCTL_SERVER_ID=FREIGHTCTL",
		"-e", "FREIGHTCTL_LOGIN="+login, "-e", "FREIGHTCTL_PASSWORD="+password,
		"-e", "FREIGHTCTL_TLS_CA_PEM="+string(certPEM), waarpPeerImage); err != nil {
		t.Fatal(out, err)
	}
	t.Cleanup(func() {
		if t.Failed() {
			logs, _ := docker(context.Background(), nil, "exec", container, "sh", "-c", "tail -60 log/gatewayd.log")
			t.Log("Waarp log:\n" + logs)
		}
		docker(context.Background(), nil, "rm", "-f", container)
	})
	cli := func(args ...string) string {
		t.Helper()
		out, err := docker(ctx, nil, append([]string{"exec", container, "bin/waarp-gateway", "-a", "http://admin:admin_password@127.0.0.1:8080"}, args...)...)
		if err != nil {
			t.Fatalf("waarp-gateway %v: %v %s", args, err, out)
		}
		return out
	}
	deadline := time.Now().Add(3 * time.Minute)
	for {
		out, _ := docker(ctx, nil, "exec", container, "sh", "-c", "grep -c 'has started' log/gatewayd.log")
		if strings.TrimSpace(out) == "1" {
			break
		}
		if time.Now().After(deadline) {
			logs, _ := docker(ctx, nil, "logs", "--tail", "40", container)
			t.Fatalf("Waarp did not start:\n%s", logs)
		}
		time.Sleep(time.Second)
	}
	data := make([]byte, 3<<20+4567)
	rand.NewChaCha8([32]byte{3, 3}).Read(data)
	if out, err := docker(ctx, data, "exec", "-i", container, "sh", "-c", "cat > data/out/resume.bin"); err != nil {
		t.Fatal(out, err)
	}
	out := cli("transfer", "add", "-f", "resume.bin", "-w", "send", "-p", "FREIGHTCTL", "-l", login, "-r", "default")
	tid := strings.TrimSpace(out[strings.LastIndex(out, "ID: ")+4:])
	wait := func(want string) string {
		t.Helper()
		end := time.Now().Add(5 * time.Minute)
		for {
			got := cli("transfer", "get", tid)
			if strings.Contains(got, want) {
				return got
			}
			if time.Now().After(end) {
				t.Fatalf("transfer %s never reached %s:\n%s", tid, want, got)
			}
			time.Sleep(time.Second)
		}
	}
	got := wait("[ERROR]")
	t.Logf("cut at checkpoint 15:\n%s", lines(got, "Error"))
	if n := len(fx.records(t, ctx)); n != 0 {
		t.Fatalf("a cut transfer was recorded: %d", n)
	}
	cli("transfer", "resume", tid)
	got = wait("[DONE]")
	t.Logf("resumed:\n%s", lines(got, "Data transferred"))
	records := fx.records(t, ctx)
	if len(records) != 1 || cut.accepted.Load() < 2 {
		t.Fatalf("records %d after %d connections", len(records), cut.accepted.Load())
	}
	r := records[0]
	if stored := fx.stored(t, ctx, r.File.ID); !bytes.Equal(stored, data) {
		t.Fatalf("stored %d bytes, want the %d Waarp sent", len(stored), len(data))
	}
	t.Logf("accepted %s: %d bytes in %d records after a resumed transfer", r.Binding.FileName, r.File.Size, r.Binding.Articles)
}

// TestPeSITPullFromStockWaarp: freightctl reads files from stock Waarp
// Gateway 0.18.0 acting as a PeSIT-TLS server (SELECT/READ over TLS 1.3),
// keeps each in custody before telling Waarp the transfer is complete,
// and Waarp confirms the counts. A missing file, a name already taken here
// and a wrong password are refused and keep nothing.
func TestPeSITPullFromStockWaarp(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Minute)
	defer cancel()
	fx := newFixture(t, ctx, 64<<20)
	dir := fx.dir
	ssl := func(args ...string) {
		t.Helper()
		cmd := exec.Command("openssl", args...)
		cmd.Dir = dir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("openssl %v: %v %s", args, err, out)
		}
	}
	ssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-noenc", "-days", "1", "-subj", "/CN=waarp.test",
		"-addext", "subjectAltName=DNS:waarp.test", "-addext", "extendedKeyUsage=serverAuth", "-keyout", "waarp.key", "-out", "waarp.pem")
	read := func(name string) []byte {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	id := secure.NewID()[:8]
	network := "freightctl-pesit-" + id
	if out, err := docker(ctx, nil, "network", "create", network); err != nil {
		t.Fatal(out, err)
	}
	t.Cleanup(func() { docker(context.Background(), nil, "network", "rm", network) })
	const login, password = "FREIGHTC", "Pw.4711r"
	container := "freightctl-pesit-waarp-rx-" + id
	args := []string{"run", "-d", "--name", container, "--network", network, "--network-alias", "waarp.test", "-e", "FREIGHTCTL_LISTEN_NAME=waarp.test",
		"--memory", "512m", "--cpus", "1", "--pids-limit", "256", "--label", "freightctl.purpose=pesit-interoperability",
		"-e", "FREIGHTCTL_PEER_ROLE=receiver", "-e", "FREIGHTCTL_SERVER_ID=WAARP", "-e", "FREIGHTCTL_LOGIN=" + login, "-e", "FREIGHTCTL_PASSWORD=" + password,
		"-e", "FREIGHTCTL_SERVER_CERT_PEM=" + string(read("waarp.pem")), "-e", "FREIGHTCTL_SERVER_KEY_PEM=" + string(read("waarp.key"))}
	if runtime.GOOS != "linux" {
		args = append(args, "-p", "127.0.0.1::6330")
	}
	if out, err := docker(ctx, nil, append(args, waarpPeerImage)...); err != nil {
		t.Fatal(out, err)
	}
	t.Cleanup(func() {
		if t.Failed() {
			logs, _ := docker(context.Background(), nil, "exec", container, "sh", "-c", "tail -40 log/gatewayd.log")
			t.Log("Waarp log:\n" + logs)
		}
		docker(context.Background(), nil, "rm", "-f", container)
	})
	deadline := time.Now().Add(3 * time.Minute)
	for {
		out, _ := docker(ctx, nil, "exec", container, "sh", "-c", "grep -c 'has started' log/gatewayd.log")
		if strings.TrimSpace(out) == "1" {
			break
		}
		running, _ := docker(ctx, nil, "inspect", "-f", "{{.State.Running}}", container)
		if time.Now().After(deadline) || strings.TrimSpace(running) == "false" {
			logs, _ := docker(ctx, nil, "logs", "--tail", "40", container)
			t.Fatalf("Waarp did not start:\n%s", logs)
		}
		time.Sleep(time.Second)
	}
	address := ""
	if runtime.GOOS == "linux" {
		ip, err := docker(ctx, nil, "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", container)
		if err != nil {
			t.Fatal(ip, err)
		}
		address = strings.TrimSpace(ip) + ":6330"
	} else {
		port, err := docker(ctx, nil, "port", container, "6330/tcp")
		if err != nil {
			t.Fatal(port, err)
		}
		address = strings.TrimSpace(strings.Split(port, "\n")[0])
	}
	caRef, passwordRef, wrongRef := filepath.Join(dir, "waarp-ca.pem"), filepath.Join(dir, "pull.password"), filepath.Join(dir, "wrong.password")
	protectedFile(t, caRef, read("waarp.pem"))
	protectedFile(t, passwordRef, []byte(password+"\n"))
	protectedFile(t, wrongRef, []byte("Nope1234"))
	statement := make([]byte, 2<<20+999)
	rand.NewChaCha8([32]byte{5, 5}).Read(statement)
	if out, err := docker(ctx, statement, "exec", "-i", container, "sh", "-c", "cat > data/out/statement.bin"); err != nil {
		t.Fatal(out, err)
	}
	puller := func(file, pw string) *pesitrecv.Puller {
		t.Helper()
		p, err := pesitrecv.NewPuller(ctx, fx.service, fx.writerScope, pesitrecv.PullConfig{Schema: 1,
			Destination: secure.PeSITDestination{Address: address, ServerName: "waarp.test", CAFile: caRef, CASHA256: secure.Digest(read("waarp.pem"))},
			RequesterID: login, ServerID: "WAARP", PasswordReference: pw, FileName: file, Directory: "/inbound/waarp"})
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	r, err := puller("out/statement.bin", passwordRef).PullOnce(ctx)
	if err != nil || r.State != "received" || r.SizeBytes != uint64(len(statement)) {
		t.Fatalf("pull: %+v %v", r, err)
	}
	records := fx.records(t, ctx)
	if len(records) != 1 || records[0].Binding.Profile != store.PeSITPullProfile || records[0].Binding.Target != "/inbound/waarp/statement.bin" {
		t.Fatalf("records: %+v", records)
	}
	if got := fx.stored(t, ctx, records[0].File.ID); !bytes.Equal(got, statement) {
		t.Fatalf("kept %d bytes, Waarp served %d", len(got), len(statement))
	}
	t.Logf("pulled: %+v", r)
	for name, c := range map[string][2]string{
		"a second read of a name already taken here": {"out/statement.bin", passwordRef},
		"a file Waarp does not have":                 {"out/missing.bin", passwordRef},
		"a wrong password":                           {"out/statement.bin", wrongRef},
	} {
		r, err := puller(c[0], c[1]).PullOnce(ctx)
		if err != nil || r.State != "refused" || r.FileID != "" {
			t.Fatalf("%s: %+v %v", name, r, err)
		}
		t.Logf("%s refused: %s", name, r.Diagnostic)
	}
	if n := len(fx.records(t, ctx)); n != 1 {
		t.Fatalf("refused reads were recorded: %d", n)
	}
}

// TestPeSITServeReadsToStockWaarp: stock Waarp Gateway 0.18.0, as a
// PeSIT-TLS requester, reads a file from its outbox folder on freightctl's
// server; freightctl sends it with checkpoints and records the collection
// once Waarp's counts match, before ACK(TRANS.END) 0. A file that is not in
// the outbox and a file of another folder are refused.
func TestPeSITServeReadsToStockWaarp(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Minute)
	defer cancel()
	fx := newFixture(t, ctx, 64<<20)
	dir := fx.dir
	ssl := func(args ...string) {
		t.Helper()
		cmd := exec.Command("openssl", args...)
		cmd.Dir = dir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("openssl %v: %v %s", args, err, out)
		}
	}
	ssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-noenc", "-days", "1", "-subj", "/CN=freightctl.test",
		"-addext", "subjectAltName=DNS:freightctl.test", "-addext", "extendedKeyUsage=serverAuth", "-keyout", "tls.key", "-out", "tls.pem")
	if err := os.Chmod(filepath.Join(dir, "tls.key"), 0o600); err != nil {
		t.Fatal(err)
	}
	certPEM, err := os.ReadFile(filepath.Join(dir, "tls.pem"))
	if err != nil {
		t.Fatal(err)
	}
	// The partner's outbox holds one report; another folder holds a file
	// the partner must not read.
	report := make([]byte, 1<<20+333)
	rand.NewChaCha8([32]byte{6, 6}).Read(report)
	for _, p := range []string{"/outbox", "/outbox/waarp", "/private"} {
		if _, err = fx.service.PathCommand(ctx, fx.writerScope, "mkdir"+strings.ReplaceAll(p, "/", "-"), store.PathCommand{Operation: "mkdir", Path: p}); err != nil {
			t.Fatal(err)
		}
	}
	put := func(path string, data []byte) {
		t.Helper()
		w, err := fx.service.OpenRevisionWriter(ctx, fx.writerScope, path, custody.WriteOptions{Create: true, Exclusive: true})
		if err != nil {
			t.Fatal(err)
		}
		// At most 256 KiB per write; the writer is always closed, so a
		// failure never leaves a database connection held.
		for off := 0; off < len(data) && err == nil; off += 256 << 10 {
			_, err = w.WriteAt(data[off:min(off+256<<10, len(data))], int64(off))
		}
		if err != nil {
			w.TransferError(err)
			w.Close()
			t.Fatal(err)
		}
		if err = w.Close(); err != nil {
			t.Fatal(err)
		}
	}
	put("/outbox/waarp/report.bin", report)
	put("/private/secret.bin", []byte("not for the partner"))

	id := secure.NewID()[:8]
	network := "freightctl-pesit-" + id
	if out, err := docker(ctx, nil, "network", "create", network); err != nil {
		t.Fatal(out, err)
	}
	t.Cleanup(func() { docker(context.Background(), nil, "network", "rm", network) })
	host, addHost := "127.0.0.1", "freightctl.test:host-gateway"
	if runtime.GOOS == "linux" {
		gw, err := docker(ctx, nil, "network", "inspect", "-f", "{{(index .IPAM.Config 0).Gateway}}", network)
		if err != nil {
			t.Fatal(gw, err)
		}
		host = strings.TrimSpace(gw)
		addHost = "freightctl.test:" + host
	}
	tcp, err := net.Listen("tcp", host+":0")
	if err != nil {
		t.Fatal(err)
	}
	listener, err := secure.NewPeSITListener(tcp, filepath.Join(dir, "tls.pem"), filepath.Join(dir, "tls.key"))
	if err != nil {
		t.Fatal(err)
	}
	const login, password = "WAARPC", "Pw.4711x"
	srv, err := pesitrecv.New(ctx, fx.service, fx.writerScope, pesitrecv.Config{Schema: 1, ServerID: "FREIGHTCTL",
		Partners: []pesitrecv.Partner{{RequesterID: login, Password: secure.Digest([]byte(password)), Directory: "/inbound/waarp", Outbox: "/outbox/waarp"}}})
	if err != nil {
		t.Fatal(err)
	}
	serving, stop := context.WithCancel(ctx)
	defer stop()
	go srv.Serve(serving, listener)
	port := tcp.Addr().(*net.TCPAddr).Port
	container := "freightctl-pesit-waarp-" + id
	if out, err := docker(ctx, nil, "run", "-d", "--name", container, "--network", network, "--add-host", addHost,
		"--memory", "512m", "--cpus", "1", "--pids-limit", "256", "--label", "freightctl.purpose=pesit-interoperability",
		"-e", "FREIGHTCTL_SERVER_ADDRESS=freightctl.test:"+strconv.Itoa(port), "-e", "FREIGHTCTL_SERVER_ID=FREIGHTCTL",
		"-e", "FREIGHTCTL_LOGIN="+login, "-e", "FREIGHTCTL_PASSWORD="+password,
		"-e", "FREIGHTCTL_TLS_CA_PEM="+string(certPEM), waarpPeerImage); err != nil {
		t.Fatal(out, err)
	}
	t.Cleanup(func() {
		if t.Failed() {
			logs, _ := docker(context.Background(), nil, "exec", container, "sh", "-c", "tail -40 log/gatewayd.log")
			t.Log("Waarp log:\n" + logs)
		}
		docker(context.Background(), nil, "rm", "-f", container)
	})
	cli := func(args ...string) string {
		t.Helper()
		out, err := docker(ctx, nil, append([]string{"exec", container, "bin/waarp-gateway", "-a", "http://admin:admin_password@127.0.0.1:8080"}, args...)...)
		if err != nil {
			t.Fatalf("waarp-gateway %v: %v %s", args, err, out)
		}
		return out
	}
	deadline := time.Now().Add(3 * time.Minute)
	for {
		out, _ := docker(ctx, nil, "exec", container, "sh", "-c", "grep -c 'has started' log/gatewayd.log")
		if strings.TrimSpace(out) == "1" {
			break
		}
		if time.Now().After(deadline) {
			logs, _ := docker(ctx, nil, "logs", "--tail", "40", container)
			t.Fatalf("Waarp did not start:\n%s", logs)
		}
		time.Sleep(time.Second)
	}
	read := func(file string) (string, string) {
		t.Helper()
		out := cli("transfer", "add", "-f", file, "-w", "receive", "-p", "FREIGHTCTL", "-l", login, "-r", "default")
		tid := strings.TrimSpace(out[strings.LastIndex(out, "ID: ")+4:])
		end := time.Now().Add(5 * time.Minute)
		for {
			got := cli("transfer", "get", tid)
			for _, state := range []string{"[DONE]", "[ERROR]"} {
				if strings.Contains(got, state) {
					return state, got
				}
			}
			if time.Now().After(end) {
				t.Fatalf("transfer %s did not finish:\n%s", tid, got)
			}
			time.Sleep(time.Second)
		}
	}
	if state, got := read("report.bin"); state != "[DONE]" {
		t.Fatalf("read: %s", got)
	}
	kept, err := exec.CommandContext(ctx, "docker", "exec", container, "cat", "data/in/report.bin").Output()
	if err != nil || !bytes.Equal(kept, report) {
		t.Fatalf("Waarp kept %d bytes, want the %d served (%v)", len(kept), len(report), err)
	}
	collections := func() []store.PeSITCollection {
		x, err := fx.db.Begin(ctx, fx.writerScope)
		if err != nil {
			t.Fatal(err)
		}
		defer x.Tx.Rollback(ctx)
		rows, err := x.Tx.Query(ctx, `SELECT evidence FROM pesit_outbound_collections`)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		var out []store.PeSITCollection
		for rows.Next() {
			var raw []byte
			var c store.PeSITCollection
			if err = rows.Scan(&raw); err != nil || json.Unmarshal(raw, &c) != nil {
				t.Fatal(err)
			}
			out = append(out, c)
		}
		return out
	}
	c := collections()
	if len(c) != 1 || c[0].Path != "/outbox/waarp/report.bin" || c[0].SizeBytes != int64(len(report)) || c[0].RequesterID != login || c[0].Records < 1 {
		t.Fatalf("collections: %+v", c)
	}
	t.Logf("collected: %+v", c[0])
	for _, file := range []string{"missing.bin", "secret.bin"} {
		if state, got := read(file); state != "[ERROR]" {
			t.Fatalf("%s: %s", file, got)
		} else {
			t.Logf("%s refused:\n%s", file, lines(got, "Error"))
		}
	}
	if n := len(collections()); n != 1 {
		t.Fatalf("refused reads were recorded: %d", n)
	}
}

// TestPeSITAcknowledgementFromStockWaarp: freightctl's requester writes a
// file to stock Waarp Gateway 0.18.0 (PeSIT-TLS server) under transfer
// number 4242; Waarp's SENDMESSAGE task then calls freightctl's PeSIT server
// with an end-to-end acknowledgement (MSG, file type 0, the transfer number
// and file name), which freightctl records before answering ACK(MSG) 0.
func TestPeSITAcknowledgementFromStockWaarp(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Minute)
	defer cancel()
	fx := newFixture(t, ctx, 64<<20)
	dir := fx.dir
	ssl := func(args ...string) {
		t.Helper()
		cmd := exec.Command("openssl", args...)
		cmd.Dir = dir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("openssl %v: %v %s", args, err, out)
		}
	}
	ssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-noenc", "-days", "1", "-subj", "/CN=freightctl.test",
		"-addext", "subjectAltName=DNS:freightctl.test", "-addext", "extendedKeyUsage=serverAuth", "-keyout", "tls.key", "-out", "tls.pem")
	ssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-noenc", "-days", "1", "-subj", "/CN=waarp.test",
		"-addext", "subjectAltName=DNS:waarp.test", "-addext", "extendedKeyUsage=serverAuth", "-keyout", "waarp.key", "-out", "waarp.pem")
	if err := os.Chmod(filepath.Join(dir, "tls.key"), 0o600); err != nil {
		t.Fatal(err)
	}
	read := func(name string) []byte {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	id := secure.NewID()[:8]
	network := "freightctl-pesit-" + id
	if out, err := docker(ctx, nil, "network", "create", network); err != nil {
		t.Fatal(out, err)
	}
	t.Cleanup(func() { docker(context.Background(), nil, "network", "rm", network) })
	host, addHost := "127.0.0.1", "freightctl.test:host-gateway"
	if runtime.GOOS == "linux" {
		gw, err := docker(ctx, nil, "network", "inspect", "-f", "{{(index .IPAM.Config 0).Gateway}}", network)
		if err != nil {
			t.Fatal(gw, err)
		}
		host = strings.TrimSpace(gw)
		addHost = "freightctl.test:" + host
	}
	tcp, err := net.Listen("tcp", host+":0")
	if err != nil {
		t.Fatal(err)
	}
	listener, err := secure.NewPeSITListener(tcp, filepath.Join(dir, "tls.pem"), filepath.Join(dir, "tls.key"))
	if err != nil {
		t.Fatal(err)
	}
	srv, err := pesitrecv.New(ctx, fx.service, fx.writerScope, pesitrecv.Config{Schema: 1, ServerID: "FREIGHTCTL",
		Partners: []pesitrecv.Partner{{RequesterID: "WAARPACK", Password: secure.Digest([]byte("Ack.4711")), Directory: "/inbound/waarp", Messages: true}}})
	if err != nil {
		t.Fatal(err)
	}
	serving, stop := context.WithCancel(ctx)
	defer stop()
	go srv.Serve(serving, listener)
	container := "freightctl-pesit-waarp-rx-" + id
	args := []string{"run", "-d", "--name", container, "--network", network, "--network-alias", "waarp.test", "--add-host", addHost,
		"--memory", "512m", "--cpus", "1", "--pids-limit", "256", "--label", "freightctl.purpose=pesit-interoperability",
		"-e", "FREIGHTCTL_LISTEN_NAME=waarp.test", "-e", "FREIGHTCTL_PEER_ROLE=receiver", "-e", "FREIGHTCTL_SERVER_ID=WAARP",
		"-e", "FREIGHTCTL_LOGIN=FREIGHTC", "-e", "FREIGHTCTL_PASSWORD=Pw.4711q",
		"-e", "FREIGHTCTL_SERVER_CERT_PEM=" + string(read("waarp.pem")), "-e", "FREIGHTCTL_SERVER_KEY_PEM=" + string(read("waarp.key")),
		"-e", "FREIGHTCTL_ACK_ADDRESS=freightctl.test:" + strconv.Itoa(tcp.Addr().(*net.TCPAddr).Port), "-e", "FREIGHTCTL_ACK_SERVER_ID=FREIGHTCTL",
		"-e", "FREIGHTCTL_ACK_LOGIN=WAARPACK", "-e", "FREIGHTCTL_ACK_PASSWORD=Ack.4711", "-e", "FREIGHTCTL_ACK_CA_PEM=" + string(read("tls.pem"))}
	if runtime.GOOS != "linux" {
		args = append(args, "-p", "127.0.0.1::6330")
	}
	if out, err := docker(ctx, nil, append(args, waarpPeerImage)...); err != nil {
		t.Fatal(out, err)
	}
	t.Cleanup(func() {
		if t.Failed() {
			logs, _ := docker(context.Background(), nil, "exec", container, "sh", "-c", "tail -40 log/gatewayd.log")
			t.Log("Waarp log:\n" + logs)
		}
		docker(context.Background(), nil, "rm", "-f", container)
	})
	deadline := time.Now().Add(3 * time.Minute)
	for {
		out, _ := docker(ctx, nil, "exec", container, "sh", "-c", "grep -c 'has started' log/gatewayd.log")
		if strings.TrimSpace(out) == "1" {
			break
		}
		running, _ := docker(ctx, nil, "inspect", "-f", "{{.State.Running}}", container)
		if time.Now().After(deadline) || strings.TrimSpace(running) == "false" {
			logs, _ := docker(ctx, nil, "logs", "--tail", "40", container)
			t.Fatalf("Waarp did not start:\n%s", logs)
		}
		time.Sleep(time.Second)
	}
	address := ""
	if runtime.GOOS == "linux" {
		ip, err := docker(ctx, nil, "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", container)
		if err != nil {
			t.Fatal(ip, err)
		}
		address = strings.TrimSpace(ip) + ":6330"
	} else {
		port, err := docker(ctx, nil, "port", container, "6330/tcp")
		if err != nil {
			t.Fatal(port, err)
		}
		address = strings.TrimSpace(strings.Split(port, "\n")[0])
	}
	caRef := filepath.Join(dir, "waarp-ca.pem")
	protectedFile(t, caRef, read("waarp.pem"))
	conn, err := secure.DialPeSIT(ctx, secure.PeSITDestination{Address: address, ServerName: "waarp.test", CAFile: caRef, CASHA256: secure.Digest(read("waarp.pem"))})
	if err != nil {
		t.Fatal(err)
	}
	data := []byte("account,amount\nA-1,10\nA-2,20\n")
	res, err := pesit.Send(ctx, conn, pesit.InitiatorConfig{RequesterID: "FREIGHTC", ServerID: "WAARP", Password: []byte("Pw.4711q"),
		SyncIntervalKB: 64, SyncWindow: 2, Timeout: time.Minute},
		pesit.OutboundFile{FileName: "in/acked.csv", TransferID: 4242, Created: time.Now().UTC().Format("060102150405"), ArticleLength: 4096,
			Size: int64(len(data)), Open: func(o int64) io.Reader { return bytes.NewReader(data[o:]) }})
	conn.Close()
	if err != nil || res.Stage != pesit.StageConfirm {
		t.Fatalf("send: %+v %v", res, err)
	}
	messages := func() []store.PeSITMessage {
		x, err := fx.db.Begin(ctx, fx.writerScope)
		if err != nil {
			t.Fatal(err)
		}
		defer x.Tx.Rollback(ctx)
		rows, err := x.Tx.Query(ctx, `SELECT evidence FROM pesit_messages`)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		var out []store.PeSITMessage
		for rows.Next() {
			var raw []byte
			var m store.PeSITMessage
			if err = rows.Scan(&raw); err != nil || json.Unmarshal(raw, &m) != nil {
				t.Fatal(err)
			}
			out = append(out, m)
		}
		return out
	}
	var got []store.PeSITMessage
	for i := 0; i < 60 && len(got) == 0; i++ {
		time.Sleep(time.Second)
		got = messages()
	}
	if len(got) != 1 || got[0].RequesterID != "WAARPACK" || got[0].TransferID != 4242 || got[0].FileName != "acked.csv" || got[0].FileType != 0 ||
		!strings.HasPrefix(got[0].Text, "ACK ") {
		t.Fatalf("acknowledgements: %+v", got)
	}
	t.Logf("acknowledgement recorded: %+v", got[0])
	if out, _ := docker(ctx, nil, "exec", container, "sh", "-c", "grep -c 'SENDMESSAGE: sending message' log/gatewayd.log"); strings.TrimSpace(out) != "1" {
		t.Fatalf("Waarp did not log its SENDMESSAGE: %s", out)
	}
}

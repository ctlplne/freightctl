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
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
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

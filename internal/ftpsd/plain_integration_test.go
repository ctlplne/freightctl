//go:build integration

package ftpsd_test

import (
	"bufio"
	"bytes"
	"context"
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
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/egress/egresstest"
	"github.com/ctlplne/freightctl/internal/ftpsclient"
	"github.com/ctlplne/freightctl/internal/ftpsd"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/jackc/pgx/v5/pgxpool"
)

type plainFixture struct {
	ctx       context.Context
	admin     *pgxpool.Pool
	service   *custody.Service
	root      store.Scope
	rootToken string
	dir       string
	cert, key string
}

func plainSetup(t *testing.T) *plainFixture {
	t.Helper()
	adminPath, runtimePath := os.Getenv("FREIGHTCTL_TEST_ADMIN_FILE"), os.Getenv("FREIGHTCTL_TEST_RUNTIME_FILE")
	if adminPath == "" || runtimePath == "" {
		t.Fatal("real PostgreSQL required: set FREIGHTCTL_TEST_ADMIN_FILE and FREIGHTCTL_TEST_RUNTIME_FILE; see docs/development.md")
	}
	if _, err := exec.LookPath("curl"); err != nil {
		t.Fatal("stock curl is required for the plain FTP journey")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	t.Cleanup(cancel)
	secret, err := secure.ReadSecret(adminPath, 4096)
	if err != nil {
		t.Fatal(err)
	}
	admin, err := pgxpool.New(ctx, string(secret.Bytes))
	secret.Close()
	if err != nil {
		t.Fatal("open test administrator reference")
	}
	t.Cleanup(admin.Close)
	db, err := store.Open(ctx, runtimePath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Pool.Close)
	dir := t.TempDir()
	disk, err := custody.Open(filepath.Join(dir, "custody"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = disk.Close() })
	f := &plainFixture{ctx: ctx, admin: admin, dir: dir, cert: filepath.Join(dir, "ftps.crt"), key: filepath.Join(dir, "ftps.key"),
		service: &custody.Service{DB: db, Disk: disk, MaxFile: 1 << 20, MaxStored: 8 << 20, NamespaceMaxEntries: 1000, UploadCheckpointBytes: 64 << 10}}
	tokenPath := filepath.Join(dir, "root.token")
	if err = secure.WriteToken(tokenPath); err != nil {
		t.Fatal(err)
	}
	f.root.Tenant, f.root.Partner = secure.NewID(), secure.NewID()
	if err = store.Provision(ctx, adminPath, f.root.Tenant, f.root.Partner, tokenPath); err != nil {
		t.Fatal(err)
	}
	f.rootToken = f.readToken(t, tokenPath)
	f.root.TokenHash = secure.Digest([]byte(f.rootToken))
	if err = secure.DevCertificate(f.cert, f.key); err != nil {
		t.Fatal(err)
	}
	mode := uint32(0o777) // shared with the confined accounts below
	if _, err = f.service.PathCommand(ctx, f.root, "plain-drop", store.PathCommand{Operation: "mkdir", Path: "/partner-drop", Mode: &mode}); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *plainFixture) readToken(t *testing.T, path string) string {
	t.Helper()
	token, err := secure.ReadSecret(path, 64)
	if err != nil {
		t.Fatal(err)
	}
	defer token.Close()
	return string(token.Bytes)
}

// account creates a credential with the given folder and permissions and
// returns its 64-hex password.
func (f *plainFixture) account(t *testing.T, label, root string, permissions ...string) string {
	t.Helper()
	path := filepath.Join(f.dir, label+".token")
	if err := secure.WriteToken(path); err != nil {
		t.Fatal(err)
	}
	token := f.readToken(t, path)
	command := store.AccountCommand{Operation: "create", ID: secure.NewID(), CredentialHash: secure.Digest([]byte(token)),
		Policy: &store.AccountPolicy{Label: label, Root: root, Permissions: permissions}}
	if _, err := f.service.DB.ChangeAccount(f.ctx, f.root, "plain-account-"+label, command); err != nil {
		t.Fatal(err)
	}
	return token
}

func (f *plainFixture) serve(t *testing.T, plain *ftpsd.PlainPolicy) string {
	t.Helper()
	identity, err := secure.LoadFTPSIdentity(f.cert, f.key)
	if err != nil {
		t.Fatal(err)
	}
	server, err := ftpsd.New(f.service, ftpsd.Options{Identity: identity, MaxConnections: 4, MaxWriters: 1, ListLimit: 100, SessionLimit: 30 * time.Second, IdleLimit: 5 * time.Second, Plain: plain})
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
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(5 * time.Second):
			t.Error("plain FTP server did not join its sockets")
		}
	})
	return listener.Addr().String()
}

// curl runs the stock client with the credential in a private config file,
// never on its command line, and returns its exit code and output.
func (f *plainFixture) curl(t *testing.T, password string, args ...string) (int, []byte) {
	t.Helper()
	config := filepath.Join(t.TempDir(), "curl.config")
	if err := os.WriteFile(config, []byte("user = \""+f.root.Tenant+"/"+f.root.Partner+":"+password+"\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(f.ctx, "curl", append([]string{"--disable", "--config", config, "--silent", "--show-error", "--max-time", "20", "--disable-eprt"}, args...)...)
	out, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		return exit.ExitCode(), out
	}
	if err != nil {
		t.Fatal(err)
	}
	return 0, out
}

type rawFTP struct {
	conn   net.Conn
	reader *bufio.Reader
}

func dialRaw(t *testing.T, addr string) (*rawFTP, string) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	r := &rawFTP{conn: conn, reader: bufio.NewReader(conn)}
	return r, r.reply(t)
}
func (r *rawFTP) reply(t *testing.T) string {
	t.Helper()
	var all strings.Builder
	for {
		line, err := r.reader.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		all.WriteString(line)
		if len(line) >= 4 && line[3] == ' ' {
			return all.String()
		}
	}
}
func (r *rawFTP) send(t *testing.T, line string) string {
	t.Helper()
	if _, err := io.WriteString(r.conn, line+"\r\n"); err != nil {
		t.Fatal(err)
	}
	return r.reply(t)
}

// Plain FTP is a postcard: anyone on the path can read the password and the
// file. The journey proves stock curl can send, list and fetch through the
// real database and custody under the explicit profile, and that every way
// past the policy is refused: no opt-in, an unlisted network, a credential
// that could do more than move files in one folder, PROT P without TLS, and
// AUTH TLS after a plain login. AUTH TLS on the same listener keeps the
// ordinary encrypted rules.
func TestPlainFTPCompatibilityIsOptInConfinedAndRecorded(t *testing.T) {
	f := plainSetup(t)
	confined := f.account(t, "drop", "/partner-drop", "read", "list", "write", "manage_paths")
	deliverer := f.account(t, "deliverer", "/partner-drop", "read", "list", "write", "deliver")
	whole := f.account(t, "whole", "/", "read", "list", "write")
	payload := []byte("invoice,total\nA-1,-12.50\n")
	local := filepath.Join(f.dir, "invoice.csv")
	if err := os.WriteFile(local, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	stored := func(name string) []byte {
		_, stream, err := f.service.DownloadPath(f.ctx, f.root, "/partner-drop/"+name)
		if errors.Is(err, store.ErrNotFound) {
			return nil
		}
		if err != nil {
			t.Fatal(err)
		}
		defer stream.Close()
		got, err := io.ReadAll(stream)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}

	// Without the opt-in, a plain login is refused before the password.
	closed := f.serve(t, nil)
	if code, out := f.curl(t, confined, "-T", local, "ftp://"+closed+"/never.csv"); code == 0 || stored("never.csv") != nil {
		t.Fatalf("plain FTP accepted without the opt-in: %d %s", code, out)
	}
	raw, banner := dialRaw(t, closed)
	if strings.Contains(banner, "WARNING") || !strings.HasPrefix(raw.send(t, "USER "+f.root.Tenant+"/"+f.root.Partner), "534 ") {
		t.Fatalf("encrypted-only listener: %q", banner)
	}

	// An unlisted client network must still use TLS.
	elsewhere := f.serve(t, &ftpsd.PlainPolicy{Networks: []*net.IPNet{{IP: net.IPv4(10, 255, 0, 0), Mask: net.CIDRMask(16, 32)}}})
	if code, out := f.curl(t, confined, "-T", local, "ftp://"+elsewhere+"/never.csv"); code == 0 || stored("never.csv") != nil {
		t.Fatalf("unlisted network used plain FTP: %d %s", code, out)
	}

	addr := f.serve(t, &ftpsd.PlainPolicy{Networks: []*net.IPNet{{IP: net.IPv4(127, 0, 0, 1), Mask: net.CIDRMask(32, 32)}}})
	raw, banner = dialRaw(t, addr)
	if !strings.HasPrefix(banner, "220 ") || !strings.Contains(banner, "plain FTP compatibility") || !strings.Contains(banner, "unencrypted") {
		t.Fatalf("missing visible warning: %q", banner)
	}
	if got := raw.send(t, "PBSZ 0"); !strings.HasPrefix(got, "534 ") {
		t.Fatalf("PBSZ without TLS: %q", got)
	}
	if got := raw.send(t, "PROT P"); !strings.HasPrefix(got, "534 ") {
		t.Fatalf("PROT P without TLS: %q", got)
	}
	if got := raw.send(t, "USER "+f.root.Tenant+"/"+f.root.Partner); !strings.HasPrefix(got, "331 ") {
		t.Fatalf("USER: %q", got)
	}
	if got := raw.send(t, "PASS "+confined); !strings.HasPrefix(got, "230 ") {
		t.Fatalf("confined plain login: %q", got)
	}
	if got := raw.send(t, "AUTH TLS"); !strings.HasPrefix(got, "503 ") {
		t.Fatalf("AUTH TLS after a plain login: %q", got)
	}
	raw.send(t, "QUIT")

	// Credentials that could do more than move files in one folder never
	// log in without TLS: the root administrator, a folder credential that
	// may also deliver, and a transfer-only credential for the whole
	// namespace.
	for name, password := range map[string]string{"root": f.rootToken, "deliver": deliverer, "whole namespace": whole} {
		if code, out := f.curl(t, password, "-T", local, "ftp://"+addr+"/never.csv"); code != 67 || stored("never.csv") != nil {
			t.Fatalf("%s credential over plain FTP: exit %d %s", name, code, out)
		}
	}

	// Stock curl sends, lists and fetches with the confined credential. Its
	// "/" is its own folder, /partner-drop in the shared namespace.
	if code, out := f.curl(t, confined, "-T", local, "ftp://"+addr+"/invoice.csv"); code != 0 {
		t.Fatalf("plain upload: %d %s", code, out)
	}
	if got := stored("invoice.csv"); !bytes.Equal(got, payload) {
		t.Fatalf("stored bytes %q", got)
	}
	if code, out := f.curl(t, confined, "--list-only", "ftp://"+addr+"/"); code != 0 || strings.TrimSpace(string(out)) != "invoice.csv" {
		t.Fatalf("plain list: %d %q", code, out)
	}
	fetched := filepath.Join(f.dir, "fetched.csv")
	if code, out := f.curl(t, confined, "-o", fetched, "ftp://"+addr+"/invoice.csv"); code != 0 {
		t.Fatalf("plain download: %d %s", code, out)
	}
	if got, err := os.ReadFile(fetched); err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("downloaded %q %v", got, err)
	}

	// AUTH TLS on the same listener keeps the encrypted profile, where the
	// root credential is allowed and sees the same file.
	ca, err := os.ReadFile(f.cert)
	if err != nil {
		t.Fatal(err)
	}
	client, err := ftpsclient.New(egresstest.Here(f.ctx), secure.FTPSDestination{Address: addr, ServerName: "localhost", Mode: "explicit", User: f.root.Tenant + "/" + f.root.Partner,
		CAFile: f.cert, CASHA256: secure.Digest(ca), PasswordFile: filepath.Join(f.dir, "root.token"), PasswordSHA256: f.root.TokenHash}, func() error { return nil })
	if err != nil {
		t.Fatal("encrypted login on the compatibility listener:", err)
	}
	size, err := client.Size("/partner-drop/invoice.csv")
	client.Close()
	if err != nil || size != int64(len(payload)) {
		t.Fatal("encrypted size", size, err)
	}

	// The database records each plain session as such, with its warning.
	var plain, encrypted int
	if err = f.admin.QueryRow(f.ctx, `SELECT count(*) FILTER (WHERE payload->>'protocol'='ftp-plain' AND payload->>'tls_profile'='none' AND payload->>'compatibility_profile'=$3 AND payload->>'warning' LIKE 'credential_and_payload_unencrypted%'),
		count(*) FILTER (WHERE payload->>'protocol'='ftps-explicit') FROM events WHERE tenant_id=$1 AND partner_id=$2 AND kind='ProtocolSessionStarted'`,
		f.root.Tenant, f.root.Partner, ftpsd.PlainProfile).Scan(&plain, &encrypted); err != nil {
		t.Fatal(err)
	}
	// One raw login and three curl sessions (send, list, fetch).
	if plain != 4 || encrypted != 1 {
		t.Fatalf("recorded sessions: plain %d encrypted %d", plain, encrypted)
	}
}

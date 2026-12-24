//go:build integration && (darwin || (linux && smalldisk))

package api

import (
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
	"github.com/ctlplne/freightctl/internal/ftpsd"
	"github.com/ctlplne/freightctl/internal/sftpd"
	"github.com/ctlplne/freightctl/internal/store"
)

// TestStockClientsOnAFullDisk sends files with the programs that partners
// really use: OpenSSH's sftp and scp (its old protocol, -O) and curl over
// FTPS. The custody disk is a real small one with about 3 MiB free.
//
//  1. Each sends 4 MiB. Each fails, with the reason its protocol has for a
//     full disk, and never the name of a folder on the server. Nothing is
//     published, and what had arrived gives its room back: a small file still
//     goes through right after.
//  2. With space freed the same three commands succeed, byte for byte.
//  3. The disk has room but the quota is used up: the same again, with the
//     quota as the reason.
func TestStockClientsOnAFullDisk(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Minute)
	defer cancel()
	if version, err := exec.Command("curl", "--version").Output(); err != nil || !bytes.Contains(bytes.SplitN(version, []byte("\n"), 2)[0], []byte("OpenSSL/")) {
		t.Fatal("stock curl built on OpenSSL must be first on PATH for FTPS data connections", err)
	}
	service, scope, admin, _, references := browserAPIWithReferences(t, 10*time.Minute)
	mount := smallDisk(t)
	storage := filepath.Join(mount, "custody")
	disk, err := custody.Open(storage)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { disk.Close() })
	service.Disk, service.MaxFile, service.MaxStored = disk, 32<<20, 256<<20
	filler := fill(t, mount)
	private := t.TempDir()
	path := func(name string) string { return filepath.Join(private, name) }

	// SSH: one key for the partner, one host key pinned by address.
	if err = os.WriteFile(path("owner.token"), admin.Bytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", path("client")).CombinedOutput(); err != nil {
		t.Fatal(err, string(out))
	}
	public, err := secure.ReadSSHPublic(path("client.pub"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = store.ManageSSHKey(ctx, references.Admin, path("owner.token"), scope.Tenant, scope.Partner, public, ""); err != nil {
		t.Fatal(err)
	}
	identity, err := service.DB.Identity(ctx, scope)
	if err != nil {
		t.Fatal(err)
	}
	if err = secure.GenerateSSHHostIdentity(path("host"), path("host.pub")); err != nil {
		t.Fatal(err)
	}
	hostWire, err := os.ReadFile(path("host.pub"))
	if err != nil {
		t.Fatal(err)
	}
	ssh, err := sftpd.New(service, sftpd.Limits{Connections: 8, Writers: 4})
	if err != nil {
		t.Fatal(err)
	}
	listen := func(serve func(context.Context, net.Listener) error) (port string) {
		t.Helper()
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		serving, stop := context.WithCancel(ctx)
		done := make(chan error, 1)
		go func() { done <- serve(serving, l) }()
		t.Cleanup(func() { stop(); l.Close(); <-done })
		_, port, _ = net.SplitHostPort(l.Addr().String())
		return port
	}
	sshPort := listen(func(ctx context.Context, l net.Listener) error {
		return secure.ServeSFTP(ctx, l, secure.SSHOptions{HostKeyFile: path("host"), MaxConnections: 8, SessionLimit: 2 * time.Minute, IdleLimit: 30 * time.Second, LegacySCP: ssh.LegacySCP},
			service.DB.AllowSSHKey, ssh.Session)
	})
	if err = os.WriteFile(path("known"), append([]byte("[127.0.0.1]:"+sshPort+" "), hostWire...), 0o600); err != nil {
		t.Fatal(err)
	}
	// FTPS: the same account, with its token as the password.
	if err = secure.DevCertificate(path("ftps.crt"), path("ftps.key")); err != nil {
		t.Fatal(err)
	}
	certificate, err := secure.LoadFTPSIdentity(path("ftps.crt"), path("ftps.key"))
	if err != nil {
		t.Fatal(err)
	}
	ftps, err := ftpsd.New(service, ftpsd.Options{Identity: certificate, MaxConnections: 4, MaxWriters: 2, ListLimit: 100, SessionLimit: 2 * time.Minute, IdleLimit: 30 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	ftpsPort := listen(ftps.Serve)
	if err = os.WriteFile(path("curl.config"), []byte("user = \""+scope.Tenant+"/"+scope.Partner+":"+string(admin.Bytes)+"\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	large, small := make([]byte, 4<<20), make([]byte, 100<<10)
	secure.FillRandom(large)
	secure.FillRandom(small)
	for name, data := range map[string][]byte{"large": large, "small": small} {
		if err = os.WriteFile(path(name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	options := []string{"-F", "/dev/null", "-oBatchMode=yes", "-oStrictHostKeyChecking=yes", "-oUserKnownHostsFile=" + path("known"), "-oGlobalKnownHostsFile=/dev/null",
		"-oIdentitiesOnly=yes", "-oIdentityAgent=none", "-oProxyCommand=none", "-oConnectTimeout=10", "-i", path("client"), "-P", sshPort}
	curl := func(source, target string) *exec.Cmd {
		return exec.CommandContext(ctx, "curl", "--disable", "--config", path("curl.config"), "--silent", "--show-error", "--verbose", "--ssl-reqd", "--cacert", path("ftps.crt"),
			"--max-time", "60", "--upload-file", source, "ftp://127.0.0.1:"+ftpsPort+target)
	}
	// curl reads the server's answer only once it has nothing more to send. If
	// it is still sending when the server gives up, it stops at the broken
	// connection and prints that instead. So it gets the file here as a slow
	// line would bring it, and no more of it once the server has given up.
	slowly := func(data []byte, target string) (string, error) {
		t.Helper()
		command := curl("-", target)
		feed, err := command.StdinPipe()
		if err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		command.Stdout, command.Stderr = &out, &out
		if err = command.Start(); err != nil {
			t.Fatal(err)
		}
		for len(data) > 0 {
			n := min(len(data), 64<<10)
			if _, err = feed.Write(data[:n]); err != nil {
				break
			}
			if data = data[n:]; n == 64<<10 {
				time.Sleep(50 * time.Millisecond)
			}
			if len(large)-len(data) > 1<<20 && arrivals(t, service, scope) == 0 {
				break
			}
		}
		_ = feed.Close()
		err = command.Wait()
		return out.String(), err
	}
	send := func(program, file, target string) (string, error) {
		t.Helper()
		var command *exec.Cmd
		switch program {
		case "sftp":
			if err := os.WriteFile(path("batch"), []byte("put "+path(file)+" "+target+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			command = exec.CommandContext(ctx, "sftp", append(append([]string{"-b", path("batch")}, options...), identity.SSHUsername+"@127.0.0.1")...)
		case "scp":
			command = exec.CommandContext(ctx, "scp", append(append([]string{"-O"}, options...), path(file), identity.SSHUsername+"@127.0.0.1:"+target)...)
		case "curl":
			command = curl(path(file), target)
		}
		out, err := command.CombinedOutput()
		return string(out), err
	}
	programs := []string{"sftp", "scp", "curl"}
	refused := func(when, name string, reasons map[string]string) {
		t.Helper()
		for _, program := range programs {
			var out string
			var err error
			if program == "curl" {
				out, err = slowly(large, name+program)
			} else {
				out, err = send(program, "large", name+program)
			}
			if err == nil || !strings.Contains(out, reasons[program]) {
				t.Fatalf("%s: %s ended with %v and does not say %q: %s", when, program, err, reasons[program], lastLines(out))
			}
			for _, line := range strings.Split(out, "\n") {
				if strings.Contains(line, reasons[program]) && !strings.HasPrefix(line, "sftp> ") {
					t.Logf("%s, %s prints: %s", when, program, strings.TrimSpace(line))
				}
			}
			if strings.Contains(out, mount) || strings.Contains(out, "no space left on device") {
				t.Fatalf("%s: %s shows the server's own folders: %s", when, program, lastLines(out))
			}
			if _, err = service.StatPath(ctx, scope, name+program); !errors.Is(err, store.ErrNotFound) {
				t.Fatalf("%s: %s left something under the name: %v", when, program, err)
			}
			waitForArrivals(t, service, scope, 0)
			target := strings.Replace(name, "large", "small", 1) + program
			if out, err = send(program, "small", target); err != nil {
				t.Fatalf("%s: a small file by %s: %v %s", when, program, err, lastLines(out))
			}
			same(t, ctx, service, scope, target, small)
		}
	}
	refused("on a full disk", "/large-by-", map[string]string{"sftp": "large-by-sftp", "scp": "custody storage is full; retry after space is freed", "curl": "< 452 "})

	if err = os.Remove(filler); err != nil {
		t.Fatal(err)
	}
	for _, program := range programs {
		if out, err := send(program, "large", "/large-by-"+program); err != nil {
			t.Fatalf("with space freed %s failed: %v %s", program, err, lastLines(out))
		}
		same(t, ctx, service, scope, "/large-by-"+program, large)
	}

	// The quota leaves 3 MiB too, on a disk with more.
	stored, _, err := disk.Usage()
	if err != nil {
		t.Fatal(err)
	}
	service.MaxStored = stored + 3<<20
	refused("at the quota", "/more-large-by-", map[string]string{"sftp": "large-by-sftp", "scp": "the storage quota is reached", "curl": "< 552 "})
}

// same compares a published file with what was sent.
func same(t *testing.T, ctx context.Context, service *custody.Service, scope store.Scope, target string, want []byte) {
	t.Helper()
	_, reader, err := service.DownloadPath(ctx, scope, target)
	if err != nil {
		t.Fatalf("%s: %v", target, err)
	}
	defer reader.Close()
	got, err := io.ReadAll(reader)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("%s holds %d bytes, %d were sent: %v", target, len(got), len(want), err)
	}
}

func lastLines(out string) string {
	return out[max(0, len(out)-600):]
}

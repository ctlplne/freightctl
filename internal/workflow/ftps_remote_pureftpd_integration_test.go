//go:build integration && ftpdpeer

package workflow

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/delivery"
	"github.com/ctlplne/freightctl/internal/store"
)

// Remote FTPS storage (C-REMOTE-FTP) against an independent server: stock
// pure-ftpd 1.0.54, the unmodified upstream release built non-root by
// scripts/install-pureftpd-nonroot.sh (explicit and implicit builds). Its
// certificate authority is made by stock OpenSSL. freightctl only sees the
// server through FTPS; the test reads the server's own folder to observe
// what really landed, independently of anything freightctl reports.
type remoteFTPD struct {
	home, address, log string
	args               []string
	cmd                *exec.Cmd
}

func (p *remoteFTPD) start(t *testing.T) {
	t.Helper()
	log, err := os.OpenFile(p.log, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	p.cmd = exec.Command(p.args[0], p.args[1:]...)
	p.cmd.Stdout, p.cmd.Stderr = log, log
	// pure-ftpd forks one child per session; the group is stopped as one.
	p.cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err = p.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	log.Close()
	for i := 0; ; i++ {
		if c, err := net.Dial("tcp", p.address); err == nil {
			c.Close()
			return
		}
		if i > 100 {
			out, _ := os.ReadFile(p.log)
			t.Fatalf("stock pure-ftpd did not listen: %s", out)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func (p *remoteFTPD) stop() {
	if p.cmd != nil && p.cmd.Process != nil {
		syscall.Kill(-p.cmd.Process.Pid, syscall.SIGKILL)
		p.cmd.Wait()
		p.cmd = nil
	}
}

func (p *remoteFTPD) file(name string) string { return filepath.Join(p.home, filepath.FromSlash(name)) }

// tree is every name, size and modification time under the server's folder:
// a read-only recovery must leave it exactly as it was.
func (p *remoteFTPD) tree(t *testing.T) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.WalkDir(p.home, func(name string, e fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := e.Info()
		if err != nil {
			return err
		}
		out[name] = fmt.Sprint(info.Mode(), info.Size(), info.ModTime().UnixNano())
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func freeTCPPort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

type remoteFTPSKit struct {
	dir, password string
	caPEM         []byte
}

func newRemoteFTPSKit(t *testing.T) *remoteFTPSKit {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "freightctl-remote-ftps")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	k := &remoteFTPSKit{dir: dir}
	k.ssl(t, "req", "-new", "-newkey", "rsa:3072", "-noenc", "-x509", "-sha256", "-days", "1", "-subj", "/CN=freightctl-remote-ftps-CA",
		"-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign", "-keyout", "ca.key", "-out", "ca.pem")
	k.ssl(t, "req", "-new", "-newkey", "rsa:3072", "-noenc", "-subj", "/CN=127.0.0.1", "-keyout", "server.key", "-out", "server.csr")
	k.write(t, "server.ext", []byte("subjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth\n"))
	k.ssl(t, "x509", "-req", "-in", "server.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-days", "1", "-sha256", "-extfile", "server.ext", "-out", "server.pem")
	// A second, unrelated authority: pinning it must refuse the server.
	k.ssl(t, "req", "-new", "-newkey", "rsa:3072", "-noenc", "-x509", "-sha256", "-days", "1", "-subj", "/CN=freightctl-stranger-CA",
		"-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign", "-keyout", "stranger.key", "-out", "stranger.pem")
	ca, err := os.ReadFile(filepath.Join(dir, "ca.pem"))
	if err != nil {
		t.Fatal(err)
	}
	k.caPEM = ca
	random := make([]byte, 32)
	if _, err = rand.Read(random); err != nil {
		t.Fatal(err)
	}
	k.password = hex.EncodeToString(random)
	k.write(t, "password", []byte(k.password))
	return k
}

func (k *remoteFTPSKit) ssl(t *testing.T, args ...string) {
	t.Helper()
	c := exec.Command("openssl", args...)
	c.Dir = k.dir
	if out, err := c.CombinedOutput(); err != nil {
		t.Fatalf("independent OpenSSL %s: %v %s", args[0], err, out)
	}
}

func (k *remoteFTPSKit) write(t *testing.T, name string, data []byte) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(k.dir, name), data, 0o600); err != nil {
		t.Fatal(err)
	}
}

// server starts one pure-ftpd with one virtual account confined to its own
// home, TLS 1.3 required on control and data connections.
func (k *remoteFTPSKit) server(t *testing.T, name, mode string, extra ...string) *remoteFTPD {
	t.Helper()
	build := ".cache/freightctl-pureftpd-1.0.54-nonroot"
	if mode == "implicit" {
		build += "-implicit"
	}
	bin := filepath.Join("..", "..", build)
	if dir := os.Getenv("FREIGHTCTL_REMOTE_FTPD_DIR"); dir != "" {
		bin = dir + strings.TrimPrefix(build, ".cache/freightctl-pureftpd-1.0.54-nonroot")
	}
	server, pw := filepath.Join(bin, "sbin", "pure-ftpd"), filepath.Join(bin, "bin", "pure-pw")
	for _, p := range []string{server, pw} {
		if _, err := os.Stat(p); err != nil {
			t.Fatalf("stock pure-ftpd required (run scripts/install-pureftpd-nonroot.sh %s): %v", mode, err)
		}
	}
	home := filepath.Join(k.dir, name+"-home")
	for _, d := range []string{home, filepath.Join(home, "stage"), filepath.Join(home, "inbox")} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	add := exec.Command(pw, "useradd", "freightctl-remote", "-u", fmt.Sprint(os.Getuid()), "-g", fmt.Sprint(os.Getgid()), "-d", home,
		"-f", filepath.Join(k.dir, name+".passwd"), "-m", "-F", filepath.Join(k.dir, name+".pdb"))
	add.Stdin = strings.NewReader(k.password + "\n" + k.password + "\n")
	if out, err := add.CombinedOutput(); err != nil {
		t.Fatalf("pure-pw: %v %s", err, out)
	}
	port := freeTCPPort(t)
	passive := 40000 + port%20000
	args := append([]string{server, "-S", fmt.Sprintf("127.0.0.1,%d", port), "-4", "-H", "-E", "-A", "-l", "puredb:" + filepath.Join(k.dir, name+".pdb"),
		"-Y", "3", "-2", filepath.Join(k.dir, "server.pem") + "," + filepath.Join(k.dir, "server.key"), "-p", fmt.Sprintf("%d:%d", passive, passive+20),
		"-P", "127.0.0.1", "-c", "8", "-C", "8", "-I", "30", "-U", "077:077"}, extra...)
	p := &remoteFTPD{home: home, address: fmt.Sprintf("127.0.0.1:%d", port), args: args, log: filepath.Join(k.dir, name+".log")}
	p.start(t)
	t.Cleanup(p.stop)
	return p
}

func (k *remoteFTPSKit) definition(address, mode string) delivery.FTPSDefinition {
	return delivery.FTPSDefinition{
		Destination: secure.FTPSDestination{Address: address, ServerName: "127.0.0.1", Mode: mode, User: "freightctl-remote",
			CAFile: filepath.Join(k.dir, "ca.pem"), CASHA256: secure.Digest(k.caPEM),
			PasswordFile: filepath.Join(k.dir, "password"), PasswordSHA256: secure.Digest([]byte(k.password))},
		StagingDirectory: "/stage",
		ReceiverContract: store.FTPSReceiverContract{Schema: 1,
			DocumentSHA256:    secure.Digest([]byte("stock pure-ftpd remote storage fixture: private /stage, rename may replace, receiver deduplicates by delivery id, exact read-back receipt; not enterprise qualification")),
			StagingVisibility: "receiver-private", Rename: "may-replace", Duplicates: "receiver-deduplicates-delivery-id", Receipt: "exact-readback"},
	}
}

// replyCutProxy relays one FTPS control connection to the server and closes
// it, instead of relaying, the first time the server answers after cut()
// becomes true. TLS stays end to end: the proxy never sees a command, only
// that the server spoke. Data connections go straight to the server.
type replyCutProxy struct {
	net.Listener
	target string
	cut    atomic.Pointer[func() bool]
	fired  atomic.Bool
	wg     sync.WaitGroup
}

func newReplyCutProxy(t *testing.T, target string) *replyCutProxy {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &replyCutProxy{Listener: l, target: target}
	p.wg.Add(1)
	go func() {
		defer p.wg.Done()
		for {
			client, err := l.Accept()
			if err != nil {
				return
			}
			server, err := net.Dial("tcp", target)
			if err != nil {
				client.Close()
				continue
			}
			p.wg.Add(2)
			go func() { defer p.wg.Done(); io.Copy(server, client); server.Close() }()
			go func() {
				defer p.wg.Done()
				defer client.Close()
				buf := make([]byte, 32<<10)
				for {
					n, err := server.Read(buf)
					if n > 0 {
						if f := p.cut.Load(); f != nil && !p.fired.Load() && (*f)() && p.fired.CompareAndSwap(false, true) {
							server.Close()
							return
						}
						if _, werr := client.Write(buf[:n]); werr != nil {
							return
						}
					}
					if err != nil {
						return
					}
				}
			}()
		}
	}()
	t.Cleanup(func() { l.Close(); p.wg.Wait() })
	return p
}

func (p *replyCutProxy) after(f func() bool) { p.cut.Store(&f) }

func observationCode(t *testing.T, d *store.Delivery) string {
	t.Helper()
	var o struct {
		Code string `json:"code"`
	}
	if err := json.Unmarshal(d.Observation, &o); err != nil {
		t.Fatal(err)
	}
	return o.Code
}

func queueRemoteFTPS(t *testing.T, f *fixture, s *delivery.Service, spec delivery.FTPSDefinition, file *store.File, key string) *store.Delivery {
	t.Helper()
	r := delivery.Request{FileID: file.ID, Directory: "/inbox", Filename: "payroll.csv", FTPS: &spec}
	created, err := s.Create(f.ctx, f.scope, key, r)
	if err != nil {
		t.Fatal(err)
	}
	queued, err := s.Command(f.ctx, f.scope, created.Delivery.ID, key+"-queue", "approve", created.Delivery.DefinitionHash, created.Delivery.Revision)
	if err != nil {
		t.Fatal(err)
	}
	return queued.Delivery
}

func acceptRemotePayload(t *testing.T, f *fixture, name string, data []byte) *store.File {
	t.Helper()
	file, _, err := f.s.Custody.Accept(f.ctx, f.scope, name, int64(len(data)), secure.Digest(data), bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	return file
}

// remotePayload holds bytes FTP or a text-mode client would be tempted to
// change: CRLF, bare LF and CR, NUL and every other byte value.
func remotePayload(size int) []byte {
	out := make([]byte, 0, size)
	seed := []byte("account,amount\r\n0001,1.01\n0002,2.02\r\x00")
	for i := 0; len(out) < size; i++ {
		out = append(out, seed...)
		out = append(out, byte(i))
	}
	return out[:size]
}

func requireRemoteBytes(t *testing.T, p *remoteFTPD, name string, want []byte) {
	t.Helper()
	got, err := os.ReadFile(p.file(name))
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("server holds different bytes at %s (%d, want %d): %v", name, len(got), len(want), err)
	}
}

func requireRemoteAbsent(t *testing.T, p *remoteFTPD, name string) {
	t.Helper()
	if _, err := os.Lstat(p.file(name)); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("%s exists on the server: %v", name, err)
	}
}

func TestRemoteFTPSStorageStockPureFTPDBytesRenameAndRecovery(t *testing.T) {
	kit := newRemoteFTPSKit(t)
	payload := remotePayload(256 << 10)

	for _, mode := range []string{"explicit", "implicit"} {
		t.Run("publish-"+mode, func(t *testing.T) {
			f, s, reviewer, account := outboundFixture(t)
			server := kit.server(t, "publish-"+mode, mode)
			file := acceptRemotePayload(t, f, "remote-"+mode, payload)
			d := queueRemoteFTPS(t, f, s, kit.definition(server.address, mode), file, "remote-"+mode)
			if _, err := s.Work(f.ctx, f.scope, d.ID); !errors.Is(err, store.ErrDispatchApproval) {
				t.Fatal("worker reached the remote server without independent approval", err)
			}
			if len(server.tree(t)) != 3 {
				t.Fatal("an unapproved delivery wrote to the server")
			}
			approveFTPS(t, f, s, d, reviewer, account)
			done, err := s.Work(f.ctx, f.scope, d.ID)
			if err != nil || done.State != "succeeded" || done.Attempts != 1 {
				t.Fatal("remote FTPS publish", done, err)
			}
			requireRemoteBytes(t, server, "/inbox/"+d.ID+"-payroll.csv", payload)
			requireRemoteAbsent(t, server, "/stage/.freightctl-"+d.ID+".partial")
			var receipt map[string]any
			json.Unmarshal(done.Observation, &receipt)
			if receipt["code"] != "remote_file_integrity_observed" || receipt["sha256"] != secure.Digest(payload) || receipt["rename_acknowledged"] != true ||
				receipt["readback_completion_acknowledged"] != true || receipt["file_fsync_acknowledged"] != false || receipt["business_acceptance"] != "unknown" {
				t.Fatal("receipt overstates or misses what the server showed", receipt)
			}
			log, _ := os.ReadFile(server.log)
			if bytes.Contains(log, []byte(kit.password)) {
				t.Fatal("password reached the server log")
			}
		})
	}

	// The receiver contract says the rename may replace: pure-ftpd's RNTO
	// replaces an existing file at the final name, and freightctl proves the
	// replacement by reading the final name back.
	t.Run("rename-replaces", func(t *testing.T) {
		f, s, reviewer, account := outboundFixture(t)
		server := kit.server(t, "replace", "explicit")
		file := acceptRemotePayload(t, f, "replace", payload)
		d := queueRemoteFTPS(t, f, s, kit.definition(server.address, "explicit"), file, "replace")
		approveFTPS(t, f, s, d, reviewer, account)
		if err := os.WriteFile(server.file("/inbox/"+d.ID+"-payroll.csv"), []byte("someone else's file"), 0o600); err != nil {
			t.Fatal(err)
		}
		done, err := s.Work(f.ctx, f.scope, d.ID)
		if err != nil || done.State != "succeeded" {
			t.Fatal("rename over an existing name", done, err)
		}
		requireRemoteBytes(t, server, "/inbox/"+d.ID+"-payroll.csv", payload)
	})

	// The server dies in the middle of the upload. The intent was committed
	// before STOR, so the outcome is ambiguous, nothing is published under the
	// final name, and freightctl never sends again on its own.
	t.Run("upload-cut", func(t *testing.T) {
		f, s, reviewer, account := outboundFixture(t)
		big := remotePayload(4 << 20)
		server := kit.server(t, "cut", "explicit", "-T", "512:")
		file := acceptRemotePayload(t, f, "cut", big)
		d := queueRemoteFTPS(t, f, s, kit.definition(server.address, "explicit"), file, "cut")
		approveFTPS(t, f, s, d, reviewer, account)
		stage := server.file("/stage/.freightctl-" + d.ID + ".partial")
		killed := make(chan bool, 1)
		go func() {
			for i := 0; i < 400; i++ {
				if st, err := os.Stat(stage); err == nil && st.Size() > 256<<10 {
					server.stop()
					killed <- true
					return
				}
				time.Sleep(10 * time.Millisecond)
			}
			killed <- false
		}()
		out, err := s.Work(f.ctx, f.scope, d.ID)
		if !<-killed || err != nil || out.State != "ambiguous" || observationCode(t, out) != "ftps_stage_outcome_uncertain" {
			t.Fatal("cut upload", out, err)
		}
		st, err := os.Stat(stage)
		if err != nil || st.Size() >= int64(len(big)) {
			t.Fatal("the cut did not land mid-upload", err)
		}
		requireRemoteAbsent(t, server, "/inbox/"+d.ID+"-payroll.csv")
		server.start(t)
		before := server.tree(t)
		if _, err = s.Work(f.ctx, f.scope, d.ID); !errors.Is(err, store.ErrState) {
			t.Fatal("an uncertain upload was sent again", err)
		}
		again, err := s.Reconcile(f.ctx, f.scope, d.ID)
		if err != nil || again.State != "ambiguous" || again.Attempts != out.Attempts || again.Fence != out.Fence {
			t.Fatal("reconcile invented a publication from a partial stage", again, err)
		}
		if after := server.tree(t); fmt.Sprint(after) != fmt.Sprint(before) {
			t.Fatal("read-only reconcile changed the server")
		}
	})

	// The server finishes a step and its answer is lost on the way back.
	for _, phase := range []string{"stage", "rename"} {
		t.Run("lost-reply-"+phase, func(t *testing.T) {
			f, s, reviewer, account := outboundFixture(t)
			server := kit.server(t, "lost-"+phase, "explicit")
			proxy := newReplyCutProxy(t, server.address)
			file := acceptRemotePayload(t, f, "lost-"+phase, payload)
			d := queueRemoteFTPS(t, f, s, kit.definition(proxy.Addr().String(), "explicit"), file, "lost-"+phase)
			approveFTPS(t, f, s, d, reviewer, account)
			stage, final := server.file("/stage/.freightctl-"+d.ID+".partial"), server.file("/inbox/"+d.ID+"-payroll.csv")
			proxy.after(func() bool {
				if phase == "rename" {
					_, err := os.Stat(final)
					return err == nil
				}
				st, err := os.Stat(stage)
				return err == nil && st.Size() == int64(len(payload))
			})
			out, err := s.Work(f.ctx, f.scope, d.ID)
			want := map[string]string{"stage": "ftps_stage_outcome_uncertain", "rename": "ftps_rename_outcome_uncertain"}[phase]
			if err != nil || !proxy.fired.Load() || out.State != "ambiguous" || observationCode(t, out) != want {
				t.Fatal("lost reply", out, err)
			}
			before := server.tree(t)
			if _, err = s.Work(f.ctx, f.scope, d.ID); !errors.Is(err, store.ErrState) {
				t.Fatal("an uncertain step was sent again", err)
			}
			again, err := s.Reconcile(f.ctx, f.scope, d.ID)
			if err != nil || again.Attempts != out.Attempts || again.Fence != out.Fence {
				t.Fatal("reconcile changed the sending identity", err)
			}
			if after := server.tree(t); fmt.Sprint(after) != fmt.Sprint(before) {
				t.Fatal("read-only reconcile changed the server")
			}
			if phase == "stage" {
				if again.State != "ambiguous" {
					t.Fatal("a staged copy was taken as published")
				}
				requireRemoteBytes(t, server, "/stage/.freightctl-"+d.ID+".partial", payload)
				requireRemoteAbsent(t, server, "/inbox/"+d.ID+"-payroll.csv")
				return
			}
			var receipt map[string]any
			json.Unmarshal(again.Observation, &receipt)
			if again.State != "succeeded" || receipt["rename_acknowledged"] != false || receipt["reconciled"] != true {
				t.Fatal("reconcile must prove the final bytes without inventing the lost answer", receipt)
			}
			requireRemoteBytes(t, server, "/inbox/"+d.ID+"-payroll.csv", payload)
		})
	}

	// Consent withdrawn while the staged copy is on the server: freightctl
	// rechecks authority before RNTO and never publishes.
	t.Run("withdrawn-before-rename", func(t *testing.T) {
		f, s, reviewer, account := outboundFixture(t)
		server := kit.server(t, "withdrawn", "explicit")
		proxy := newReplyCutProxy(t, server.address)
		file := acceptRemotePayload(t, f, "withdrawn", payload)
		d := queueRemoteFTPS(t, f, s, kit.definition(proxy.Addr().String(), "explicit"), file, "withdrawn")
		consent := approveFTPS(t, f, s, d, reviewer, account)
		stage := server.file("/stage/.freightctl-" + d.ID + ".partial")
		var withdrawn atomic.Bool
		withdrawal := make(chan error, 1)
		proxy.after(func() bool {
			if st, err := os.Stat(stage); err == nil && st.Size() == int64(len(payload)) && withdrawn.CompareAndSwap(false, true) {
				_, err = s.DecideDispatchReview(f.ctx, reviewer, consent.ID, "withdraw", "withdraw-during-stage", delivery.DispatchDecision{Hash: consent.Hash, Revision: consent.Revision})
				withdrawal <- err
			}
			return false
		})
		out, err := s.Work(f.ctx, f.scope, d.ID)
		if err != nil || !withdrawn.Load() || out.State != "ambiguous" {
			t.Fatal("withdrawal during the upload", out, err)
		}
		if err = <-withdrawal; err != nil {
			t.Fatal(err)
		}
		requireRemoteAbsent(t, server, "/inbox/"+d.ID+"-payroll.csv")
		requireRemoteBytes(t, server, "/stage/.freightctl-"+d.ID+".partial", payload)
	})

	// A server that cannot prove the pinned identity, or refuses the pinned
	// password, gets no bytes: the delivery waits to retry.
	t.Run("identity", func(t *testing.T) {
		server := kit.server(t, "identity", "explicit")
		for name, change := range map[string]func(*delivery.FTPSDefinition){
			"stranger CA": func(d *delivery.FTPSDefinition) {
				d.Destination.CAFile = filepath.Join(kit.dir, "stranger.pem")
				b, _ := os.ReadFile(d.Destination.CAFile)
				d.Destination.CASHA256 = secure.Digest(b)
			},
			"wrong password": func(d *delivery.FTPSDefinition) {
				kit.write(t, "wrong-password", []byte("not-the-enrolled-password"))
				d.Destination.PasswordFile = filepath.Join(kit.dir, "wrong-password")
				d.Destination.PasswordSHA256 = secure.Digest([]byte("not-the-enrolled-password"))
			},
		} {
			// approveFTPS reuses its review keys, so each case has its own tenant.
			f, s, reviewer, account := outboundFixture(t)
			spec := kit.definition(server.address, "explicit")
			change(&spec)
			key := "identity-" + strings.ReplaceAll(name, " ", "-")
			file := acceptRemotePayload(t, f, key, payload)
			d := queueRemoteFTPS(t, f, s, spec, file, key)
			approveFTPS(t, f, s, d, reviewer, account)
			out, err := s.Work(f.ctx, f.scope, d.ID)
			if err != nil || out.State != "retry" || observationCode(t, out) != "receiver_connection_failed" {
				t.Fatal(name, out, err)
			}
		}
		if len(server.tree(t)) != 3 {
			t.Fatal("a refused connection wrote to the server")
		}
	})
}

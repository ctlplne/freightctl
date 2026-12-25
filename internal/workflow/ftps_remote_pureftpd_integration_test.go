//go:build integration && ftpdpeer

package workflow

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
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
	credential, _, err := secure.NewAccountCredential()
	if err != nil {
		t.Fatal(err)
	}
	k.password = string(credential.Bytes)
	credential.Close()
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

	// The server dies in the middle of the upload. Nothing is published under
	// the final name, and when the server is back freightctl goes on where the
	// upload stopped instead of sending everything again.
	big := remotePayload(4 << 20)
	type cut struct {
		f      *fixture
		s      *delivery.Service
		server *remoteFTPD
		d      *store.Delivery
		stage  string
		size   int64
	}
	cutUpload := func(t *testing.T, name string) *cut {
		t.Helper()
		f, s, reviewer, account := outboundFixture(t)
		server := kit.server(t, name, "explicit", "-T", "1024:")
		file := acceptRemotePayload(t, f, name, big)
		d := queueRemoteFTPS(t, f, s, kit.definition(server.address, "explicit"), file, name)
		approveFTPS(t, f, s, d, reviewer, account)
		stage := server.file("/stage/.freightctl-" + d.ID + ".partial")
		killed := make(chan bool, 1)
		go func() {
			for range 3000 { // half a minute, for a busy machine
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
		if !<-killed || err != nil || out.State != "retry" || observationCode(t, out) != "receiver_stage_write_failed" {
			t.Fatal("cut upload", brief(out), err)
		}
		st, err := os.Stat(stage)
		if err != nil || st.Size() >= int64(len(big)) {
			t.Fatal("the cut did not land mid-upload", err)
		}
		requireRemoteAbsent(t, server, "/inbox/"+d.ID+"-payroll.csv")
		return &cut{f, s, server, out, stage, st.Size()}
	}
	// next makes the next attempt once its pause is over.
	next := func(t *testing.T, c *cut) *store.Delivery {
		t.Helper()
		time.Sleep(time.Until(c.d.NextAt.Add(100 * time.Millisecond)))
		out, err := c.s.Work(c.f.ctx, c.f.scope, c.d.ID)
		if err != nil {
			t.Fatal(err)
		}
		c.d = out
		return out
	}
	t.Run("upload-cut", func(t *testing.T) {
		c := cutUpload(t, "cut")
		c.server.start(t)
		// Whoever starts from the beginning cuts the file to nothing first.
		least, stop := atomic.Int64{}, make(chan struct{})
		least.Store(c.size)
		var watching sync.WaitGroup
		watching.Go(func() {
			for {
				select {
				case <-stop:
					return
				case <-time.After(2 * time.Millisecond):
				}
				if now, err := os.Stat(c.stage); err == nil && now.Size() < least.Load() {
					least.Store(now.Size())
				}
			}
		})
		done := next(t, c)
		close(stop)
		watching.Wait()
		if done.State != "succeeded" || done.Attempts != 2 {
			t.Fatal("after the server was back", done)
		}
		if least.Load() != c.size {
			t.Fatalf("it did not go on at %d bytes, but at %d", c.size, least.Load())
		}
		requireRemoteBytes(t, c.server, "/inbox/"+done.ID+"-payroll.csv", big)
		requireRemoteAbsent(t, c.server, "/stage/.freightctl-"+done.ID+".partial")
	})

	// Somebody changes the staged half before the upload goes on. That shows
	// when all of it is read back. Then nothing gets the final name, and the
	// next attempt sends the file from the beginning.
	t.Run("changed-in-between", func(t *testing.T) {
		c := cutUpload(t, "changed")
		half, err := os.OpenFile(c.stage, os.O_WRONLY, 0)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = half.WriteAt([]byte("not ours"), 1000); err != nil || half.Close() != nil {
			t.Fatal(err)
		}
		c.server.start(t)
		if out := next(t, c); out.State != "retry" || observationCode(t, out) != "receiver_stage_integrity_failed" {
			t.Fatal("a changed file went on", out)
		}
		requireRemoteAbsent(t, c.server, "/inbox/"+c.d.ID+"-payroll.csv")
		if out := next(t, c); out.State != "succeeded" || out.Attempts != 3 {
			t.Fatal("from the beginning", out)
		}
		requireRemoteBytes(t, c.server, "/inbox/"+c.d.ID+"-payroll.csv", big)
	})

	// A worker disappears in the middle of an upload. Perhaps it is only frozen,
	// and the server still has the file open for it. So the next worker removes
	// that file, and what the first still writes reaches nothing published.
	t.Run("vanished-worker", func(t *testing.T) {
		f, s, reviewer, account := outboundFixture(t)
		server := kit.server(t, "vanished", "explicit")
		file := acceptRemotePayload(t, f, "vanished", payload)
		d := queueRemoteFTPS(t, f, s, kit.definition(server.address, "explicit"), file, "vanished")
		approveFTPS(t, f, s, d, reviewer, account)
		if _, _, err := s.Claim(f.ctx, f.scope, d.ID, secure.NewID()); err != nil {
			t.Fatal(err)
		}
		frozen, err := os.Create(server.file("/stage/.freightctl-" + d.ID + ".partial"))
		if err != nil {
			t.Fatal(err)
		}
		defer frozen.Close()
		if _, err = frozen.Write(payload[:100<<10]); err != nil {
			t.Fatal(err)
		}
		waitCollectionSQL(t, f, 40*time.Second, `SELECT clock_timestamp()>=lease_until FROM delivery_intents WHERE delivery_id=$1`, d.ID)
		done, err := s.Work(f.ctx, f.scope, d.ID)
		if err != nil || done.State != "succeeded" || done.Fence != 2 {
			t.Fatal("the next worker", done, err)
		}
		if _, err = frozen.WriteAt([]byte("too late"), 1000); err != nil {
			t.Fatal(err)
		}
		requireRemoteBytes(t, server, "/inbox/"+d.ID+"-payroll.csv", payload)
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
			if phase == "stage" {
				// The whole file is in the private folder. The next attempt finds
				// it there, reads it back and only renames it.
				if err != nil || !proxy.fired.Load() || out.State != "retry" || observationCode(t, out) != "receiver_stage_write_failed" {
					t.Fatal("lost reply", out, err)
				}
				st, err := os.Stat(stage)
				if err != nil {
					t.Fatal(err)
				}
				time.Sleep(time.Until(out.NextAt.Add(100 * time.Millisecond)))
				done, err := s.Work(f.ctx, f.scope, d.ID)
				if err != nil || done.State != "succeeded" || done.Attempts != 2 {
					t.Fatal("after the lost reply", done, err)
				}
				requireRemoteBytes(t, server, "/inbox/"+d.ID+"-payroll.csv", payload)
				if now, err := os.Stat(final); err != nil || !os.SameFile(st, now) || !now.ModTime().Equal(st.ModTime()) {
					t.Fatal("the file was sent a second time", err)
				}
				return
			}
			if err != nil || !proxy.fired.Load() || out.State != "ambiguous" || observationCode(t, out) != "ftps_rename_outcome_uncertain" {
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
		if err != nil || !withdrawn.Load() || out.State != "retry" {
			t.Fatal("withdrawal during the upload", out, err)
		}
		time.Sleep(time.Until(out.NextAt.Add(100 * time.Millisecond)))
		if _, err = s.Work(f.ctx, f.scope, d.ID); !errors.Is(err, store.ErrDispatchApproval) {
			t.Fatal("it went on without consent", err)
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
			want := map[string]string{"stranger CA": "receiver_certificate_untrusted", "wrong password": "receiver_connection_failed"}[name]
			if err != nil || out.State != "retry" || observationCode(t, out) != want {
				t.Fatal(name, observationCode(t, out), err)
			}
		}
		if len(server.tree(t)) != 3 {
			t.Fatal("a refused connection wrote to the server")
		}
	})
}

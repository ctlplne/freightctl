//go:build integration && sshpeer && (linux || darwin)

package workflow

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/delivery"
	"github.com/ctlplne/freightctl/internal/store"
)

// Remote SFTP storage (C-REMOTE-SFTP) against an independent server: the
// platform's stock OpenSSH sshd and internal-sftp, run as the task user on
// loopback with keys made by stock ssh-keygen. freightctl only sees it through
// SFTP; the test reads the server's folder directly to observe what landed.
// The SFTP profile is stronger than FTPS: the stage is fsync'd and published
// with OpenSSH's exclusive hardlink, so an existing final name is never
// replaced and a stage failure before publication is safe to retry.

func remoteTree(t *testing.T, dir string) string {
	t.Helper()
	var out []string
	err := filepath.WalkDir(dir, func(name string, e fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := e.Info()
		if err != nil {
			return err
		}
		out = append(out, fmt.Sprint(name, info.Mode(), info.Size(), info.ModTime().UnixNano()))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return strings.Join(out, "\n")
}

func queueRemoteSFTP(t *testing.T, f *fixture, s *delivery.Service, r *mixedStockReceiver, address, hostPublic string, file *store.File, key string) *store.Delivery {
	t.Helper()
	request := delivery.Request{FileID: file.ID, Address: address, User: r.user, Directory: r.directory, Filename: "payroll.csv",
		HostPublicFile: hostPublic, KeyFile: r.client, KeyPublicFile: r.client + ".pub"}
	created, err := s.Create(f.ctx, f.scope, key, request)
	if err != nil {
		t.Fatal(err)
	}
	queued, err := s.Command(f.ctx, f.scope, created.Delivery.ID, key+"-queue", "approve", created.Delivery.DefinitionHash, created.Delivery.Revision)
	if err != nil {
		t.Fatal(err)
	}
	return queued.Delivery
}

func approveRemoteSFTP(t *testing.T, f *fixture, s *delivery.Service, d *store.Delivery, reviewer store.Scope, account store.AccountCommand) {
	t.Helper()
	p, r, _ := proposeDispatch(t, f, s, d, account.ID, "sftp-review")
	if p.Definition.Schema != 1 || p.Definition.Effect.Protocol != "sftp" {
		t.Fatal("wrong approved protocol", p.Definition.Schema, p.Definition.Effect.Protocol)
	}
	if _, _, err := decideDispatch(t, f, s, reviewer, r, "approve", "sftp-consent"); err != nil {
		t.Fatal(err)
	}
}

func TestRemoteSFTPStorageStockOpenSSHIdentityBytesOutageAndRecovery(t *testing.T) {
	payload := remotePayload(4 << 20)
	type peer struct {
		f        *fixture
		s        *delivery.Service
		reviewer store.Scope
		account  store.AccountCommand
		r        *mixedStockReceiver
		host     string
		file     *store.File
	}
	start := func(t *testing.T) *peer {
		f, s, reviewer, account := outboundFixture(t)
		r := newStockSFTPPeer(t, f, false)
		return &peer{f: f, s: s, reviewer: reviewer, account: account, r: r, host: filepath.Join(filepath.Dir(r.directory), "host.pub"),
			file: acceptRemotePayload(t, f, "remote-sftp", payload)}
	}
	direct := func(p *peer) string { return "127.0.0.1:" + p.r.port }
	final := func(p *peer, d *store.Delivery) string { return filepath.Join(p.r.directory, d.ID+"-payroll.csv") }
	stage := func(p *peer, d *store.Delivery, fence int) string {
		return filepath.Join(p.r.directory, fmt.Sprintf(".freightctl-%s-%d.partial", d.ID, fence))
	}
	requireFile := func(t *testing.T, name string, want []byte) {
		t.Helper()
		got, err := os.ReadFile(name)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("server holds different bytes at %s (%d, want %d): %v", filepath.Base(name), len(got), len(want), err)
		}
	}
	requireAbsent := func(t *testing.T, name string) {
		t.Helper()
		if _, err := os.Lstat(name); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("%s exists on the server: %v", filepath.Base(name), err)
		}
	}

	t.Run("publish", func(t *testing.T) {
		p := start(t)
		d := queueRemoteSFTP(t, p.f, p.s, p.r, direct(p), p.host, p.file, "publish")
		empty := remoteTree(t, p.r.directory)
		if _, err := p.s.Work(p.f.ctx, p.f.scope, d.ID); !errors.Is(err, store.ErrDispatchApproval) {
			t.Fatal("worker reached the remote server without independent approval", err)
		}
		if remoteTree(t, p.r.directory) != empty || p.r.sessions(t) != 0 {
			t.Fatal("an unapproved delivery contacted the server")
		}
		approveRemoteSFTP(t, p.f, p.s, d, p.reviewer, p.account)
		done, err := p.s.Work(p.f.ctx, p.f.scope, d.ID)
		if err != nil || done.State != "succeeded" || done.Attempts != 1 {
			t.Fatal("remote SFTP publish", done, err)
		}
		requireFile(t, final(p, d), payload)
		requireAbsent(t, stage(p, d, 1))
		var receipt map[string]any
		json.Unmarshal(done.Observation, &receipt)
		if receipt["code"] != "remote_file_integrity_observed" || receipt["file_fsync_acknowledged"] != true || receipt["reconciled"] != false ||
			receipt["business_acceptance"] != "unknown" || receipt["directory_power_loss_durability"] != "not established" {
			t.Fatal("receipt overstates or misses what the server showed", receipt)
		}
	})

	// The hardlink publication never replaces: an existing final name blocks
	// the delivery before any byte is staged, and the other file is untouched.
	t.Run("final-name-taken", func(t *testing.T) {
		p := start(t)
		d := queueRemoteSFTP(t, p.f, p.s, p.r, direct(p), p.host, p.file, "taken")
		approveRemoteSFTP(t, p.f, p.s, d, p.reviewer, p.account)
		if err := os.WriteFile(final(p, d), []byte("someone else's file"), 0o600); err != nil {
			t.Fatal(err)
		}
		out, err := p.s.Work(p.f.ctx, p.f.scope, d.ID)
		if err != nil || out.State != "blocked" || observationCode(t, out) != "reserved_destination_exists_or_unreadable" {
			t.Fatal("existing final name", out, err)
		}
		requireFile(t, final(p, d), []byte("someone else's file"))
		requireAbsent(t, stage(p, d, 1))
	})

	// A server presenting a key other than the pinned one gets nothing.
	t.Run("host-identity", func(t *testing.T) {
		p := start(t)
		other := filepath.Join(filepath.Dir(p.r.directory), "other-host")
		mixedReceiverCommand(t, p.f, "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", other)
		d := queueRemoteSFTP(t, p.f, p.s, p.r, direct(p), other+".pub", p.file, "identity")
		approveRemoteSFTP(t, p.f, p.s, d, p.reviewer, p.account)
		before := remoteTree(t, p.r.directory)
		out, err := p.s.Work(p.f.ctx, p.f.scope, d.ID)
		if err != nil || out.State != "retry" || observationCode(t, out) != "receiver_host_key_changed" {
			t.Fatal("unpinned host key", out.State, observationCode(t, out), err)
		}
		if remoteTree(t, p.r.directory) != before || p.r.sessions(t) != 0 {
			t.Fatal("a server with the wrong host key authenticated or received bytes")
		}
	})

	// The connection drops in the middle of the upload. Nothing was published,
	// so the delivery retries; the next attempt stages under a new fence name
	// and publishes. The first partial copy is kept, never guessed away.
	t.Run("outage-mid-upload", func(t *testing.T) {
		p := start(t)
		proxy := newReplyCutProxy(t, direct(p))
		d := queueRemoteSFTP(t, p.f, p.s, p.r, proxy.Addr().String(), p.host, p.file, "outage")
		approveRemoteSFTP(t, p.f, p.s, d, p.reviewer, p.account)
		first := stage(p, d, 1)
		proxy.after(func() bool { st, err := os.Stat(first); return err == nil && st.Size() > 256<<10 })
		out, err := p.s.Work(p.f.ctx, p.f.scope, d.ID)
		if err != nil || !proxy.fired.Load() || out.State != "retry" {
			t.Fatal("outage during the upload", out, err)
		}
		code := observationCode(t, out)
		if !strings.HasPrefix(code, "receiver_stage_") {
			t.Fatal("outage was not a stage failure", code)
		}
		t.Log("outage observation:", code)
		st, err := os.Stat(first)
		if err != nil || st.Size() >= int64(len(payload)) {
			t.Fatal("the outage did not land mid-upload", err)
		}
		requireAbsent(t, final(p, d))
		// The retry waits out its backoff: an immediate Work is refused.
		if _, err = p.s.Work(p.f.ctx, p.f.scope, d.ID); !errors.Is(err, store.ErrState) || !out.NextAt.After(time.Now().Add(-time.Second)) {
			t.Fatal("the retry ignored its backoff", out.NextAt, err)
		}
		time.Sleep(time.Until(out.NextAt) + 500*time.Millisecond)
		done, err := p.s.Work(p.f.ctx, p.f.scope, d.ID)
		if err != nil || done.State != "succeeded" || done.Attempts != 2 || done.Fence != 2 {
			t.Fatal("retry after the outage", done, err)
		}
		requireFile(t, final(p, d), payload)
		requireAbsent(t, stage(p, d, 2))
		if st, err := os.Stat(first); err != nil || st.Size() >= int64(len(payload)) {
			t.Fatal("the first partial copy was not kept as it was", err)
		}
	})

	// The server links the final name and its answer is lost. The delivery is
	// ambiguous and never sent again; read-only reconcile proves the exact
	// final bytes without changing the server.
	t.Run("lost-publication-reply", func(t *testing.T) {
		p := start(t)
		proxy := newReplyCutProxy(t, direct(p))
		d := queueRemoteSFTP(t, p.f, p.s, p.r, proxy.Addr().String(), p.host, p.file, "lost")
		approveRemoteSFTP(t, p.f, p.s, d, p.reviewer, p.account)
		proxy.after(func() bool { _, err := os.Stat(final(p, d)); return err == nil })
		out, err := p.s.Work(p.f.ctx, p.f.scope, d.ID)
		if err != nil || !proxy.fired.Load() || out.State != "ambiguous" || observationCode(t, out) != "publication_outcome_uncertain" {
			t.Fatal("lost publication reply", out, err)
		}
		before := remoteTree(t, p.r.directory)
		if _, err = p.s.Work(p.f.ctx, p.f.scope, d.ID); !errors.Is(err, store.ErrState) {
			t.Fatal("an uncertain publication was sent again", err)
		}
		again, err := p.s.Reconcile(p.f.ctx, p.f.scope, d.ID)
		if err != nil || again.State != "succeeded" || again.Attempts != out.Attempts || again.Fence != out.Fence {
			t.Fatal("reconcile", again, err)
		}
		var receipt map[string]any
		json.Unmarshal(again.Observation, &receipt)
		if receipt["reconciled"] != true || receipt["file_fsync_acknowledged"] != false {
			t.Fatal("reconcile invented the lost answer", receipt)
		}
		if remoteTree(t, p.r.directory) != before {
			t.Fatal("read-only reconcile changed the server")
		}
		requireFile(t, final(p, d), payload)
	})
}

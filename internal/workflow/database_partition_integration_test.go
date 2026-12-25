//go:build integration

package workflow

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/delivery"
)

// partition relays TCP to PostgreSQL until it is cut: then every relayed
// connection closes at once and new ones are refused, the way a worker sees
// its database vanish behind a failed switch or firewall.
type partition struct {
	listener net.Listener
	mu       sync.Mutex
	conns    []net.Conn
	cut      bool
}

func newPartition(t *testing.T, upstream string) *partition {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &partition{listener: l}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			u, err := net.Dial("tcp", upstream)
			if err != nil {
				c.Close()
				continue
			}
			p.mu.Lock()
			if p.cut {
				p.mu.Unlock()
				c.Close()
				u.Close()
				continue
			}
			p.conns = append(p.conns, c, u)
			p.mu.Unlock()
			go func() { _, _ = io.Copy(u, c); u.Close() }()
			go func() { _, _ = io.Copy(c, u); c.Close() }()
		}
	}()
	t.Cleanup(p.sever)
	return p
}

func (p *partition) sever() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.cut = true
	p.listener.Close()
	for _, c := range p.conns {
		c.Close()
	}
	p.conns = nil
}

// TestWorkerCutOffFromPostgreSQLStopsWritingAndNeverPublishes pins what a
// network partition between a delivery worker and PostgreSQL does mid
// transfer. A real delivery-work process streams an 8 MiB file to a stock
// OpenSSH receiver, over a line of 2 MiB a second, and reaches the database
// through a relay; once its stage holds 64 KiB the relay is cut, so every
// database connection drops and new ones are refused. The worker asks for its
// lease in every quarter of a second, and that question can no longer be
// answered. So it must stop writing (fail closed), exit with an error and no
// receipt, and never publish. Its stage can still grow by what was under way
// and by what it sent before it asked again. Its database
// sessions ended with the cut, so its transfer slot is free again; its lease
// is not, until the database clock passes it. Then a second worker, with
// an ordinary connection, claims fence 2 and publishes the exact bytes. The
// receiver ends with one published copy, and the first worker's partial
// stage is kept where it stopped, never guessed away.
func TestWorkerCutOffFromPostgreSQLStopsWritingAndNeverPublishes(t *testing.T) {
	binary := routingKeyCLI(t)
	f := setup(t)
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	t.Cleanup(cancel)
	f.ctx = ctx
	receiver := newMixedStockReceiver(t, f)
	sender := &delivery.Service{Custody: f.s.Custody}

	// The worker's database reference points at the relay.
	secret, err := secure.ReadSecret(f.runtimePath, 4096)
	if err != nil {
		t.Fatal(err)
	}
	direct, err := url.Parse(string(secret.Bytes))
	secret.Close()
	if err != nil {
		t.Fatal(err)
	}
	relay := newPartition(t, direct.Host)
	relayed := *direct
	relayed.Host = relay.listener.Addr().String()
	relayedDSN := filepath.Join(t.TempDir(), "relayed.dsn")
	if err = os.WriteFile(relayedDSN, []byte(relayed.String()), 0o600); err != nil {
		t.Fatal(err)
	}

	payload := make([]byte, 8<<20)
	for i := range payload {
		payload[i] = byte(i*41 + i>>9)
	}
	large, _, err := f.s.Custody.Accept(f.ctx, f.scope, "partition-large", int64(len(payload)), secure.Digest(payload), bytes.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	line := newFarLine(t, "127.0.0.1:"+receiver.port, 0, 2<<20)
	created, err := sender.Create(f.ctx, f.scope, "partition-delivery", delivery.Request{FileID: large.ID, Address: line.address, User: receiver.user,
		Directory: receiver.directory, Filename: "large.dat", HostPublicFile: filepath.Join(filepath.Dir(receiver.directory), "host.pub"),
		KeyFile: receiver.client, KeyPublicFile: receiver.client + ".pub"})
	if err != nil {
		t.Fatal(err)
	}
	queued, err := sender.Command(f.ctx, f.scope, created.Delivery.ID, "partition-delivery-queue", "approve", created.Delivery.DefinitionHash, created.Delivery.Revision)
	if err != nil {
		t.Fatal(err)
	}
	id := queued.Delivery.ID
	work := func(dsn string) (*exec.Cmd, *bytes.Buffer, *bytes.Buffer, chan error) {
		t.Helper()
		var out, errs bytes.Buffer
		c := exec.Command(binary, "delivery-work", "--dsn-file", dsn, "--storage", f.storagePath, "--token-file", f.tokenPath,
			"--tenant", f.scope.Tenant, "--partner", f.scope.Partner, "--delivery-id", id)
		c.Env = append(os.Environ(), "GOMAXPROCS=1", "GOMEMLIMIT=192MiB")
		c.Stdout, c.Stderr = &out, &errs
		if err := c.Start(); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() { done <- c.Wait(); close(done) }()
		t.Cleanup(func() {
			_ = c.Process.Kill()
			<-done
		})
		return c, &out, &errs, done
	}
	stage := func(fence string) string {
		return filepath.Join(receiver.directory, ".freightctl-"+id+"-"+fence+".partial")
	}
	final := filepath.Join(receiver.directory, id+"-large.dat")

	// 1. The worker streams through the relay; cut it mid-stage.
	_, firstOut, firstErr, firstDone := work(relayedDSN)
	for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(2 * time.Millisecond) {
		if info, err := os.Stat(stage("1")); err == nil && info.Size() >= 64<<10 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the worker never began staging")
		}
	}
	relay.sever()
	cutAt := time.Now()
	atCut, err := os.Stat(stage("1"))
	if err != nil {
		t.Fatal(err)
	}
	select {
	case err = <-firstDone:
	case <-time.After(60 * time.Second):
		t.Fatal("the cut-off worker kept running")
	}
	stopped := time.Since(cutAt)
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() <= 0 || firstOut.Len() != 0 {
		t.Fatalf("the cut-off worker did not stop without a receipt: %v %q", err, firstOut.String())
	}
	// What was under way still arrives after the worker has ended.
	left, err := os.Stat(stage("1"))
	for quiet := time.Now(); err == nil && time.Since(quiet) < time.Second; time.Sleep(50 * time.Millisecond) {
		now, e := os.Stat(stage("1"))
		if e == nil && now.Size() != left.Size() {
			quiet = time.Now()
		}
		left, err = now, e
	}
	if err != nil {
		t.Fatal("the partial stage is gone", err)
	}
	// Two megabytes may be under way, and a quarter of a second adds half of one.
	if grew := left.Size() - atCut.Size(); grew > 3<<20 || left.Size() >= int64(len(payload)) || stopped > 10*time.Second {
		t.Fatalf("the cut-off worker kept writing for %s: %d bytes after the cut, %d of %d staged", stopped, grew, left.Size(), len(payload))
	}
	if _, err = os.Stat(final); !os.IsNotExist(err) {
		t.Fatal("the cut-off worker published", err)
	}
	// It says what the lost connection means, not only the driver's words.
	reason := strings.TrimSpace(firstErr.String())
	if !strings.HasPrefix(reason, "freightctl: lost the connection to PostgreSQL, so nothing after that point was recorded or done; retry once it is reachable: ") {
		t.Fatalf("the cut-off worker's explanation: %q", reason)
	}

	// 2. Its lease still holds the job until the database clock passes it.
	held, err := sender.Status(f.ctx, f.scope, id)
	if err != nil || held.State != "staging" || held.Fence != 1 || held.LeaseUntil == nil {
		t.Fatalf("the cut-off attempt's record: %+v %v", held, err)
	}
	for {
		var passed bool
		if err := f.admin.QueryRow(f.ctx, `SELECT clock_timestamp()>$1`, *held.LeaseUntil).Scan(&passed); err != nil {
			t.Fatal(err)
		}
		if passed {
			break
		}
		time.Sleep(250 * time.Millisecond)
	}

	// 3. A worker with an ordinary connection takes over and publishes.
	line.speed.Store(0)
	_, secondOut, secondErr, secondDone := work(f.runtimePath)
	select {
	case err = <-secondDone:
	case <-time.After(90 * time.Second):
		t.Fatal("the second worker did not finish")
	}
	if err != nil {
		t.Fatalf("the second worker: %v %s %s", err, secondOut.String(), secondErr.String())
	}
	done, err := sender.Status(f.ctx, f.scope, id)
	if err != nil || done.State != "succeeded" || done.Fence != 2 || done.Attempts != 2 {
		t.Fatalf("after the takeover: %+v %v", done, err)
	}
	receiver.requireBytesOf(t, f, id+"-large.dat", payload)
	entries, err := os.ReadDir(receiver.directory)
	if err != nil {
		t.Fatal(err)
	}
	published := 0
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), id+"-") {
			published++
		}
	}
	if published != 1 {
		t.Fatalf("expected one published copy, found %d", published)
	}
	if kept, err := os.Stat(stage("1")); err != nil || kept.Size() != left.Size() {
		t.Fatal("the first worker's partial stage was not kept as it stopped", err)
	}
	if _, err = os.Stat(stage("2")); !os.IsNotExist(err) {
		t.Fatal("the second worker kept its stage name", err)
	}
	t.Logf("cut off at %d bytes staged; stopped %s later with %d bytes staged, reporting %q; fence 2 published the exact %d bytes",
		atCut.Size(), stopped.Round(time.Millisecond), left.Size(), reason, len(payload))
}

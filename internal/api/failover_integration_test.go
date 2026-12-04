//go:build integration && failoverpeer && (linux || darwin)

package api

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/store"
)

// The same stock PostgreSQL image freightctl's own fixture pins, run twice
// on one task-owned Docker network: a primary and a streaming standby that
// the primary names as its synchronous standby. This is a single-machine
// rehearsal of the declared failure model, not multi-host availability.
const failoverImage = "postgres:16.15-alpine@sha256:721873c34ceb9f8d8fc265984940dc982404c105f19ad51be9fdc5970a6080ea"

type pgNode struct {
	t          *testing.T
	name, port string
}

func (n *pgNode) docker(args ...string) (string, error) {
	out, err := exec.Command("docker", args...).CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

func (n *pgNode) psql(sql string) (string, error) {
	// TCP, not the socket: the stock entrypoint's temporary initialisation
	// server listens only on the socket, so a TCP answer means the real
	// server is up.
	return n.docker("exec", n.name, "psql", "-h", "127.0.0.1", "-U", "postgres", "-d", "freightctl", "-Atc", sql)
}

func (n *pgNode) mustPSQL(sql string) string {
	n.t.Helper()
	out, err := n.psql(sql)
	if err != nil {
		n.t.Fatalf("%s: %s: %v", n.name, out, err)
	}
	return out
}

func (n *pgNode) waitFor(sql, want string, within time.Duration) {
	n.t.Helper()
	deadline := time.Now().Add(within)
	for {
		out, err := n.psql(sql)
		if err == nil && out == want {
			return
		}
		if time.Now().After(deadline) {
			n.t.Fatalf("%s: %q gave %q (%v), want %q", n.name, sql, out, err, want)
		}
		time.Sleep(250 * time.Millisecond)
	}
}

func TestPostgreSQLFailoverKeepsAcknowledgedFilesAndFencesTheOldPrimary(t *testing.T) {
	if _, err := exec.LookPath("docker"); err != nil {
		t.Fatal("docker is required for the PostgreSQL failover rehearsal")
	}
	id := secure.NewID()[:8]
	network := "freightctl-failover-" + id
	private := t.TempDir()
	adminPassword, runtimePassword, replicationPassword := secure.NewID(), secure.NewID(), secure.NewID()
	write := func(name, value string, mode os.FileMode) string {
		t.Helper()
		p := filepath.Join(private, name)
		if err := os.WriteFile(p, []byte(value), mode); err != nil {
			t.Fatal(err)
		}
		return p
	}
	// Replication needs its own role and its own pg_hba line. The script is
	// written inside the container, then the stock entrypoint runs it once
	// during initialisation; no host directory is shared.
	initScript := fmt.Sprintf(`set -eu
psql -v ON_ERROR_STOP=1 -U postgres -d postgres -c "CREATE ROLE replicator WITH REPLICATION LOGIN PASSWORD '%s'"
echo "host replication replicator all scram-sha-256" >> "$PGDATA/pg_hba.conf"
`, replicationPassword)
	cleanup := func(args ...string) { _ = exec.Command("docker", args...).Run() }
	if out, err := exec.Command("docker", "network", "create", "--label", "freightctl.purpose=postgresql-failover", network).CombinedOutput(); err != nil {
		t.Fatalf("network: %s", out)
	}
	t.Cleanup(func() { cleanup("network", "rm", network) })
	// Fixed loopback ports: a restarted container must come back at the
	// address the reference names, as a rebooted server would.
	port := func(n *pgNode) {
		t.Helper()
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		n.port = strconv.Itoa(l.Addr().(*net.TCPAddr).Port)
		_ = l.Close()
	}

	// 1. The primary.
	a := &pgNode{t: t, name: "freightctl-pg-a-" + id}
	port(a)
	if out, err := a.docker("run", "-d", "--name", a.name, "--network", network, "--label", "freightctl.purpose=postgresql-failover", "--memory", "512m", "--cpus", "1",
		"-p", "127.0.0.1:"+a.port+":5432", "-e", "POSTGRES_PASSWORD="+adminPassword, "-e", "POSTGRES_DB=freightctl", "-e", "FREIGHTCTL_INIT="+initScript,
		"--entrypoint", "sh", failoverImage, "-c", `printf '%s' "$FREIGHTCTL_INIT" > /docker-entrypoint-initdb.d/replication.sh && unset FREIGHTCTL_INIT && exec docker-entrypoint.sh postgres -c wal_level=replica -c max_wal_senders=4 -c wal_keep_size=128MB -c synchronous_commit=on`); err != nil {
		t.Fatalf("primary: %s", out)
	}
	t.Cleanup(func() {
		if t.Failed() {
			out, _ := exec.Command("docker", "logs", "--tail", "40", a.name).CombinedOutput()
			t.Logf("%s log:\n%s", a.name, out)
		}
		cleanup("rm", "-f", "-v", a.name)
	})
	a.waitFor("SELECT 1", "1", 90*time.Second)
	a.waitFor("SELECT count(*) FROM pg_roles WHERE rolname='replicator'", "1", 30*time.Second)

	// 2. The standby: a base backup of the primary, then a hot standby that
	// streams from it under the name the primary will wait for.
	b := &pgNode{t: t, name: "freightctl-pg-b-" + id}
	port(b)
	standby := fmt.Sprintf(`set -eu
mkdir -p /var/lib/postgresql/data/pgdata
chmod 700 /var/lib/postgresql/data/pgdata
pg_basebackup -D /var/lib/postgresql/data/pgdata -R -X stream -d "host=%s user=replicator password=%s application_name=freightctl_standby"
exec postgres -D /var/lib/postgresql/data/pgdata -c hot_standby=on`, a.name, replicationPassword)
	if out, err := b.docker("run", "-d", "--name", b.name, "--network", network, "--label", "freightctl.purpose=postgresql-failover", "--memory", "512m", "--cpus", "1",
		"-p", "127.0.0.1:"+b.port+":5432", "--user", "postgres", "--entrypoint", "sh", failoverImage, "-c", standby); err != nil {
		t.Fatalf("standby: %s", out)
	}
	t.Cleanup(func() {
		if t.Failed() {
			out, _ := exec.Command("docker", "logs", "--tail", "40", b.name).CombinedOutput()
			t.Logf("%s log:\n%s", b.name, out)
		}
		cleanup("rm", "-f", "-v", b.name)
	})
	a.waitFor("SELECT count(*) FROM pg_stat_replication WHERE application_name='freightctl_standby' AND state='streaming'", "1", 90*time.Second)
	// Only now does the primary wait for the standby on every commit; the
	// base backup was taken without that setting, so a promoted standby
	// does not wait for a standby of its own.
	a.mustPSQL("ALTER SYSTEM SET synchronous_standby_names='freightctl_standby'")
	a.mustPSQL("SELECT pg_reload_conf()")
	a.waitFor("SELECT sync_state FROM pg_stat_replication WHERE application_name='freightctl_standby'", "sync", 30*time.Second)

	// 3. Migrate on the primary; the runtime reference names both hosts and
	// accepts only a read-write server.
	adminRef := write("admin.dsn", fmt.Sprintf("postgres://postgres:%s@127.0.0.1:%s/freightctl?sslmode=disable", adminPassword, a.port), 0o600)
	passwordRef := write("runtime-password", runtimePassword, 0o600)
	ctx := context.Background()
	if err := store.Migrate(ctx, adminRef, passwordRef); err != nil {
		t.Fatal(err)
	}
	credentialPath := filepath.Join(private, "credential")
	if err := secure.WriteToken(credentialPath); err != nil {
		t.Fatal(err)
	}
	scope := store.Scope{Tenant: secure.NewID(), Partner: secure.NewID()}
	if err := store.Provision(ctx, adminRef, scope.Tenant, scope.Partner, credentialPath); err != nil {
		t.Fatal(err)
	}
	credential, err := secure.ReadSecret(credentialPath, 64)
	if err != nil {
		t.Fatal(err)
	}
	scope.TokenHash = secure.Digest(credential.Bytes)
	credential.Close()
	runtimeRef := write("runtime.dsn", fmt.Sprintf("postgres://freightctl_runtime:%s@127.0.0.1:%s,127.0.0.1:%s/freightctl?sslmode=disable&target_session_attrs=read-write", runtimePassword, a.port, b.port), 0o600)
	db, err := store.Open(ctx, runtimeRef)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Pool.Close)
	// The custody disk is one directory both "hosts" share: storage
	// redundancy is outside this rehearsal and is declared, not proven.
	disk, err := custody.Open(filepath.Join(private, "custody"))
	if err != nil {
		t.Fatal(err)
	}
	service := &custody.Service{DB: db, Disk: disk, MaxFile: 8 << 20, MaxStored: 64 << 20, NamespaceMaxEntries: 1000}
	files := map[string][]byte{}
	accept := func(s *custody.Service, key string, data []byte) (*store.File, bool, error) {
		f, replayed, err := s.Accept(ctx, scope, key, int64(len(data)), secure.Digest(data), bytes.NewReader(data))
		if err == nil {
			files[f.ID] = data
		}
		return f, replayed, err
	}
	readBack := func(s *custody.Service, id string) {
		t.Helper()
		f, body, err := s.Download(ctx, scope, id)
		if err != nil {
			t.Fatalf("acknowledged file %s missing: %v", id, err)
		}
		defer body.Close()
		got, _ := io.ReadAll(body)
		if !bytes.Equal(got, files[id]) || f.SHA256 != secure.Digest(files[id]) {
			t.Fatalf("acknowledged file %s differs", id)
		}
	}

	// 4. An acknowledged file is on both servers' disks before the
	// acknowledgement.
	first, _, err := accept(service, "failover-1", bytes.Repeat([]byte("invoice 1;"), 4096))
	if err != nil {
		t.Fatal(err)
	}

	// 5. Partition: the standby stops answering. The primary commits
	// locally but cannot confirm the standby has it; PostgreSQL then
	// reports success with a WARNING when the statement timeout cancels
	// the wait. freightctl does not acknowledge that commit.
	if out, err := b.docker("pause", b.name); err != nil {
		t.Fatal(out)
	}
	started := time.Now()
	_, _, err = accept(service, "failover-2", []byte("invoice 2\n"))
	if !errors.Is(err, store.ErrCommitUnconfirmed) {
		t.Fatalf("a commit the standby never confirmed was acknowledged: %v", err)
	}
	t.Logf("unconfirmed commit refused after %s", time.Since(started).Round(time.Second))

	// An operator unsticks a waiting commit with pg_cancel_backend, as
	// runbooks advise. PostgreSQL then answers COMMIT with success plus a
	// WARNING; freightctl reads the WARNING and still does not acknowledge.
	since := a.mustPSQL("SELECT clock_timestamp()")
	cancelled := make(chan error, 1)
	go func() {
		_, _, err := service.Accept(ctx, scope, "failover-2b", 11, secure.Digest([]byte("invoice 2b\n")), bytes.NewReader([]byte("invoice 2b\n")))
		cancelled <- err
	}()
	waiting := "SELECT count(*) FROM pg_stat_activity WHERE wait_event='SyncRep' AND xact_start >= '" + since + "'"
	a.waitFor(waiting, "1", 8*time.Second)
	started = time.Now()
	a.mustPSQL("SELECT pg_cancel_backend(pid) FROM pg_stat_activity WHERE wait_event='SyncRep' AND xact_start >= '" + since + "'")
	select {
	case err = <-cancelled:
		if !errors.Is(err, store.ErrCommitUnconfirmed) {
			t.Fatalf("a commit whose standby wait an operator cancelled was acknowledged: %v", err)
		}
		if time.Since(started) > 5*time.Second {
			t.Fatal("the cancelled wait was refused by the commit bound, not by the WARNING")
		}
	case <-time.After(30 * time.Second):
		t.Fatal("the cancelled commit never returned")
	}
	if out, err := b.docker("unpause", b.name); err != nil {
		t.Fatal(out)
	}
	a.waitFor("SELECT sync_state FROM pg_stat_replication WHERE application_name='freightctl_standby'", "sync", 60*time.Second)
	// The retry with the same idempotency key finds the locally committed
	// file, now replicated, and replays it instead of storing it twice.
	second, replayed, err := accept(service, "failover-2", []byte("invoice 2\n"))
	if err != nil || !replayed {
		t.Fatalf("retry after the partition: replayed=%v %v", replayed, err)
	}
	second2b, replayed, err := accept(service, "failover-2b", []byte("invoice 2b\n"))
	if err != nil || !replayed {
		t.Fatalf("retry after the cancelled wait: replayed=%v %v", replayed, err)
	}

	// 6. The primary dies. Nothing is acknowledged while no read-write
	// server exists: the standby is refused by target_session_attrs.
	if out, err := a.docker("kill", a.name); err != nil {
		t.Fatal(out)
	}
	if _, _, err = accept(service, "failover-3", []byte("invoice 3\n")); err == nil {
		t.Fatal("a file was acknowledged with no primary")
	}

	// 7. The operator promotes the standby. The same running process,
	// with the same reference, reaches it on its next connection; every
	// acknowledged file is there, and the failed request succeeds on retry.
	b.mustPSQL("SELECT pg_promote(true, 60)")
	b.waitFor("SELECT pg_is_in_recovery()", "f", 60*time.Second)
	var third *store.File
	for i := 0; ; i++ {
		third, _, err = accept(service, "failover-3", []byte("invoice 3\n"))
		if err == nil {
			break
		}
		if i > 40 {
			t.Fatalf("no recovery on the promoted standby: %v", err)
		}
		time.Sleep(250 * time.Millisecond)
	}
	for _, f := range []*store.File{first, second, second2b, third} {
		readBack(service, f.ID)
	}
	if got := b.mustPSQL("SELECT substr(pg_walfile_name(pg_current_wal_lsn()),1,8)"); got != "00000002" {
		t.Fatalf("the promoted standby is on timeline %s, not 2", got)
	}

	// 8. The old primary returns, unaware, as a read-write server on the
	// old timeline, and it is first in the reference. This process has
	// used timeline 2, so every new connection refuses the old primary and
	// falls through to the promoted standby.
	if out, err := a.docker("start", a.name); err != nil {
		t.Fatal(out)
	}
	a.waitFor("SELECT pg_is_in_recovery()", "f", 90*time.Second)
	db.Pool.Reset()
	fourth, _, err := accept(service, "failover-4", []byte("invoice 4\n"))
	if err != nil {
		t.Fatal(err)
	}
	if b.mustPSQL("SELECT count(*) FROM files WHERE file_id='"+fourth.ID+"'") != "1" || a.mustPSQL("SELECT count(*) FROM files WHERE file_id='"+fourth.ID+"'") != "0" {
		t.Fatal("a write after failover reached the old primary")
	}

	// 9. A freshly started process has no timeline floor and reaches the
	// old primary first. It may read old state there, but the old primary
	// still waits for a standby that no longer follows it, so nothing it
	// commits is acknowledged.
	stale, err := store.Open(ctx, runtimeRef)
	if err != nil {
		t.Fatal(err)
	}
	defer stale.Pool.Close()
	staleService := &custody.Service{DB: stale, Disk: disk, MaxFile: 8 << 20, MaxStored: 64 << 20, NamespaceMaxEntries: 1000}
	if fifth, _, err := accept(staleService, "failover-5", []byte("invoice 5\n")); !errors.Is(err, store.ErrCommitUnconfirmed) {
		where := ""
		if fifth != nil {
			where = fmt.Sprintf(" (old primary rows %s, promoted rows %s, old primary standbys %q, old primary sync names %q)",
				a.mustPSQL("SELECT count(*) FROM files WHERE file_id='"+fifth.ID+"'"), b.mustPSQL("SELECT count(*) FROM files WHERE file_id='"+fifth.ID+"'"),
				a.mustPSQL("SELECT string_agg(application_name||':'||sync_state, ',') FROM pg_stat_replication"), a.mustPSQL("SHOW synchronous_standby_names"))
		}
		t.Fatalf("the old primary acknowledged a write: %v%s", err, where)
	}
	t.Logf("PostgreSQL failover rehearsal: synchronous standby, unconfirmed commits (bound reached, and an operator-cancelled wait answered with a WARNING) refused and replayed after the partition, no acknowledgement without a primary, promotion reached by the same process, %d acknowledged files read back on the promoted standby, the returning old primary refused by timeline and unable to acknowledge a fresh process's write", 4)
}

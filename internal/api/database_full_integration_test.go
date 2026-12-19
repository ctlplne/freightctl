//go:build integration && dbfullpeer && (linux || darwin)

package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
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
	"github.com/jackc/pgx/v5"
)

// databaseFullImage is the stock PostgreSQL image freightctl's own fixture
// pins.
const databaseFullImage = "postgres:16.15-alpine@sha256:721873c34ceb9f8d8fc265984940dc982404c105f19ad51be9fdc5970a6080ea"

// TestFullDatabaseVolumeRefusesByNameAndRecoversWithoutRestart: PostgreSQL's
// data volume fills up under a running freightctl. Stock PostgreSQL runs in
// its own task-owned container with its data on a 160 MiB volume and its
// write-ahead log on another, as many deployments keep them, so a full data
// volume refuses writes while the server stays up. An upload is then
// refused over HTTPS with 507 database_storage_full and nothing is
// recorded or acknowledged, while reads keep working. Once the filler is
// dropped, the same request, with the same key, is accepted and reads back
// byte for byte, with no restart of freightctl or PostgreSQL.
func TestFullDatabaseVolumeRefusesByNameAndRecoversWithoutRestart(t *testing.T) {
	if _, err := exec.LookPath("docker"); err != nil {
		t.Fatal("docker is required")
	}
	ctx := context.Background()
	private, err := os.MkdirTemp("../../.private", "freightctl-dbfull-")
	if err != nil {
		t.Fatal(err)
	}
	if private, err = filepath.Abs(private); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if !t.Failed() {
			os.RemoveAll(private)
		}
	})
	write := func(name, content string) string {
		t.Helper()
		p := filepath.Join(private, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	adminPassword, runtimePassword := secure.NewID(), secure.NewID()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := strconv.Itoa(l.Addr().(*net.TCPAddr).Port)
	l.Close()
	name := "freightctl-pgfull-" + secure.NewID()[:8]
	docker := func(args ...string) (string, error) {
		out, err := exec.Command("docker", args...).CombinedOutput()
		return strings.TrimSpace(string(out)), err
	}
	// The data directory on a small tmpfs, the write-ahead log on its own:
	// small checkpoints keep the log well inside its volume.
	if out, err := docker("run", "-d", "--name", name, "--label", "freightctl.purpose=postgresql-full-volume", "--memory", "640m", "--cpus", "1",
		"--tmpfs", "/var/lib/postgresql/data:rw,size=160m", "--tmpfs", "/var/lib/postgresql/wal:rw,size=256m",
		"-p", "127.0.0.1:"+port+":5432", "-e", "POSTGRES_PASSWORD="+adminPassword, "-e", "POSTGRES_DB=freightctl", "-e", "POSTGRES_INITDB_WALDIR=/var/lib/postgresql/wal",
		databaseFullImage, "postgres", "-c", "max_wal_size=64MB", "-c", "min_wal_size=32MB"); err != nil {
		t.Fatalf("database: %s", out)
	}
	t.Cleanup(func() {
		if t.Failed() {
			out, _ := exec.Command("docker", "logs", "--tail", "40", name).CombinedOutput()
			t.Logf("%s log:\n%s", name, out)
		}
		_, _ = docker("rm", "-f", "-v", name)
	})
	for deadline := time.Now().Add(90 * time.Second); ; time.Sleep(250 * time.Millisecond) {
		// TCP, not the socket: the entrypoint's initialisation server
		// listens only on the socket.
		if out, err := docker("exec", name, "psql", "-h", "127.0.0.1", "-U", "postgres", "-d", "freightctl", "-Atc", "SELECT 1"); err == nil && out == "1" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the database did not start")
		}
	}

	adminDSN := fmt.Sprintf("postgres://postgres:%s@127.0.0.1:%s/freightctl?sslmode=disable", adminPassword, port)
	adminRef, passwordRef := write("admin.dsn", adminDSN), write("runtime-password", runtimePassword)
	if err = store.Migrate(ctx, adminRef, passwordRef); err != nil {
		t.Fatal(err)
	}
	credentialPath := filepath.Join(private, "credential")
	if err = secure.WriteToken(credentialPath); err != nil {
		t.Fatal(err)
	}
	scope := store.Scope{Tenant: secure.NewID(), Partner: secure.NewID()}
	if err = store.Provision(ctx, adminRef, scope.Tenant, scope.Partner, credentialPath); err != nil {
		t.Fatal(err)
	}
	credential, err := secure.ReadSecret(credentialPath, 64)
	if err != nil {
		t.Fatal(err)
	}
	defer credential.Close()
	db, err := store.Open(ctx, write("runtime.dsn", fmt.Sprintf("postgres://freightctl_runtime:%s@127.0.0.1:%s/freightctl?sslmode=disable", runtimePassword, port)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Pool.Close)
	disk, err := custody.Open(filepath.Join(private, "custody"))
	if err != nil {
		t.Fatal(err)
	}
	service := &custody.Service{DB: db, Disk: disk, MaxFile: 8 << 20, MaxStored: 64 << 20, NamespaceMaxEntries: 1000}
	server := httptest.NewTLSServer(NewWithBrowserLifetime(service, nil, false, time.Minute))
	t.Cleanup(server.Close)
	server.Client().Timeout = 10 * time.Second
	prefix := "/v1/tenants/" + scope.Tenant + "/partners/" + scope.Partner
	bearer := "Bearer " + string(credential.Bytes)
	data := []byte("invoice;amount\n1001;12.50\n1002;7.25\n")
	upload := func(key string, want int) []byte {
		t.Helper()
		_, body := exchangeAPIRequest(t, server, "POST", prefix+"/files", nil, map[string]string{"Authorization": bearer, "Idempotency-Key": key,
			"X-File-Size": strconv.Itoa(len(data)), "X-Content-SHA256": secure.Digest(data), "Content-Type": "application/octet-stream"}, data, want)
		return body
	}
	upload("before-full", 201)

	// Fill the data volume as the database owner: rows that cannot be
	// compressed or moved out of line, one per page, until PostgreSQL
	// refuses to extend a file.
	admin, err := pgx.Connect(ctx, adminDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close(ctx)
	if _, err = admin.Exec(ctx, `CREATE TABLE volume_filler(t text); ALTER TABLE volume_filler ALTER COLUMN t SET STORAGE PLAIN`); err != nil {
		t.Fatal(err)
	}
	for batch := 0; ; batch++ {
		_, err = admin.Exec(ctx, `INSERT INTO volume_filler SELECT repeat(md5(g::text || $1::text), 200) FROM generate_series(1, 1000) g`, strconv.Itoa(batch))
		if store.IsDatabaseFull(err) {
			break
		}
		if err != nil || batch > 100 {
			t.Fatal("filling the data volume", batch, err)
		}
	}

	// Uploads go on while existing pages have room; the first that needs
	// the database to grow is refused by name, and nothing of it is
	// recorded. Repeating it while the volume is full is refused the same
	// way, under the published contract.
	accepted, refused := 1, ""
	for n := 0; refused == "" && n < 2000; n++ {
		key := "while-full-" + strconv.Itoa(n)
		r, err := http.NewRequest("POST", server.URL+prefix+"/files", bytes.NewReader(data))
		if err != nil {
			t.Fatal(err)
		}
		for k, v := range map[string]string{"Authorization": bearer, "Idempotency-Key": key, "X-File-Size": strconv.Itoa(len(data)), "X-Content-SHA256": secure.Digest(data),
			"Content-Type": "application/octet-stream"} {
			r.Header.Set(k, v)
		}
		answer, err := server.Client().Do(r)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(io.LimitReader(answer.Body, 1<<16))
		answer.Body.Close()
		switch answer.StatusCode {
		case 201:
			accepted++
		case 507:
			refused = key
			if !strings.Contains(string(body), `"database_storage_full"`) {
				t.Fatalf("refused by another name: %s", body)
			}
		default:
			t.Fatalf("upload %d answered %d: %s", n, answer.StatusCode, body)
		}
	}
	if refused == "" {
		t.Fatal("2000 uploads fitted into a full data volume")
	}
	body := upload(refused, 507)
	var refusal struct {
		Error string `json:"error"`
	}
	if json.Unmarshal(body, &refusal) != nil || refusal.Error != "database_storage_full" {
		t.Fatalf("full database volume: %s", body)
	}
	var recorded int
	if err = admin.QueryRow(ctx, `SELECT count(*) FROM files`).Scan(&recorded); err != nil || recorded != accepted {
		t.Fatal("a refused upload was recorded", recorded, accepted, err)
	}
	// Reads keep working.
	exchangeAPIRequest(t, server, "GET", prefix+"/identity", nil, map[string]string{"Authorization": bearer}, nil, 200)

	// Space freed: the same request, with the same key, is accepted now,
	// without restarting anything, and reads back exactly.
	if _, err = admin.Exec(ctx, `DROP TABLE volume_filler`); err != nil {
		t.Fatal(err)
	}
	var recovered fileUploadResult
	if json.Unmarshal(upload(refused, 201), &recovered) != nil || recovered.File == nil || recovered.Replayed {
		t.Fatal("the retried upload after space was freed")
	}
	_, read := exchangeAPIRequest(t, server, "GET", prefix+"/files/"+recovered.File.ID, nil, map[string]string{"Authorization": bearer}, nil, 200)
	if string(read) != string(data) {
		t.Fatal("the file accepted after recovery reads back different bytes")
	}
	t.Logf("PostgreSQL's 160 MiB data volume filled under a running server: %d uploads fitted into existing pages, the next was refused with 507 database_storage_full and not recorded, reads continued, and after the filler was dropped the same keyed upload was accepted and read back exactly, with no restart", accepted-1)
}

//go:build integration

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"io"
	"log/slog"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/api"
	"github.com/ctlplne/freightctl/internal/audit"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/jackc/pgx/v5"
)

// TestOneTenantCannotFillTheStorage: three tenants send files over HTTPS to
// one storage of 4 MiB, of which one tenant may hold half. The first is
// refused at its half and by name, the second still gets its files in, and
// the third is told that the storage itself is full. The operator's command
// names who holds what.
func TestOneTenantCannotFillTheStorage(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	adminRef, runtimeRef := os.Getenv("FREIGHTCTL_TEST_ADMIN_FILE"), os.Getenv("FREIGHTCTL_TEST_RUNTIME_FILE")
	if adminRef == "" || runtimeRef == "" {
		t.Fatal("real PostgreSQL references required")
	}
	f := flag.NewFlagSet("serve", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	storedObjects(f)
	for _, wrong := range []string{"0", "101", "half"} {
		if f.Parse([]string{"--tenant-storage-percent", wrong}) == nil {
			t.Fatal("accepted", wrong)
		}
	}
	t.Cleanup(func() { _ = custody.SetTenantPercent(100) })
	if err := f.Parse([]string{"--tenant-storage-percent", "50"}); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	db, err := store.Open(ctx, runtimeRef)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Pool.Close)
	storage := filepath.Join(dir, "custody")
	disk, err := custody.Open(storage)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { disk.Close() })
	server := httptest.NewTLSServer(api.New(&custody.Service{DB: db, Disk: disk, MaxFile: 1 << 20, MaxStored: 4 << 20}, &audit.Service{DB: db}))
	t.Cleanup(server.Close)
	ca := filepath.Join(dir, "ca.pem")
	if err = os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	send := func(name string, files string) (string, *loadReport) {
		t.Helper()
		tenant, partner, token := secure.NewID(), secure.NewID(), filepath.Join(dir, name+".token")
		if err := secure.WriteToken(token); err != nil {
			t.Fatal(err)
		}
		if err := store.Provision(ctx, adminRef, tenant, partner, token); err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		runErr := runTransferLoad([]string{"--url", server.URL, "--tenant", tenant, "--partner", partner, "--token-file", token, "--ca-file", ca,
			"--timeout", "2m", "--files", files, "--size-bytes", "262144", "--concurrency", "2", "--delete=false"}, &out)
		var r loadReport
		if err := json.Unmarshal(out.Bytes(), &r); err != nil {
			t.Fatal(name, err, runErr)
		}
		return tenant, &r
	}
	greedy, r := send("greedy", "16")
	if r.Completed != 8 || r.Refused != 8 || r.Refusals["tenant_storage_quota_reached"] != 8 || r.Failed != 0 {
		t.Fatalf("a tenant at its half: %+v", r)
	}
	other, r := send("other", "7")
	if r.Completed != 7 || r.Refused+r.Failed != 0 {
		t.Fatalf("another tenant paid for it: %+v", r)
	}
	if _, r = send("late", "2"); r.Completed != 1 || r.Refusals["storage_quota_reached"] != 1 {
		t.Fatalf("a full storage: %+v", r)
	}

	var out bytes.Buffer
	if err = runStorageTenants(ctx, []string{"--storage", storage, "--max-stored-bytes", "4194304", "--tenant-storage-percent", "50"}, &out, io.Discard); err != nil {
		t.Fatal(err)
	}
	var report storageTenants
	if err = json.Unmarshal(out.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	if report.Bytes != 4<<20 || report.TenantBytes != 2<<20 || report.TenantObjects != 500_000 || len(report.Tenants) != 3 ||
		report.Tenants[0] != (custody.TenantUse{Tenant: greedy, Bytes: 2 << 20, Objects: 8}) || report.Tenants[1] != (custody.TenantUse{Tenant: other, Bytes: 7 << 18, Objects: 7}) {
		t.Fatalf("what each tenant holds: %s", out.Bytes())
	}
	// The command counts by itself where no server has done so yet.
	disk.Close()
	if err = os.Truncate(filepath.Join(storage, custody.UsageName), 256); err != nil {
		t.Fatal(err)
	}
	var again bytes.Buffer
	if err = runStorageTenants(ctx, []string{"--storage", storage, "--max-stored-bytes", "4194304"}, &again, io.Discard); err != nil || !bytes.Equal(again.Bytes(), out.Bytes()) {
		t.Fatalf("after an upgrade: %v %s", err, again.Bytes())
	}
	if err = runStorageTenants(ctx, []string{"--storage", filepath.Join(dir, "missing")}, io.Discard, io.Discard); !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
}

// TestOneTenantHasAStorageLimitOfItsOwn: the operator gives one tenant a
// smaller limit in PostgreSQL, a running server puts it into force, and only
// that tenant is refused at it. A change and its removal reach the server
// while it runs. No server and no tenant may set a limit, or see another's.
func TestOneTenantHasAStorageLimitOfItsOwn(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
	defer cancel()
	adminRef, runtimeRef := os.Getenv("FREIGHTCTL_TEST_ADMIN_FILE"), os.Getenv("FREIGHTCTL_TEST_RUNTIME_FILE")
	if adminRef == "" || runtimeRef == "" {
		t.Fatal("real PostgreSQL references required")
	}
	dir := t.TempDir()
	db, err := store.Open(ctx, runtimeRef)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Pool.Close)
	storage := filepath.Join(dir, "custody")
	disk, err := custody.Open(storage)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { disk.Close() })
	service := &custody.Service{DB: db, Disk: disk, MaxFile: 1 << 20, MaxStored: 64 << 20}
	enroll := func() store.Scope {
		t.Helper()
		token := filepath.Join(dir, secure.NewID())
		if err := secure.WriteToken(token); err != nil {
			t.Fatal(err)
		}
		tenant, partner := secure.NewID(), secure.NewID()
		if err := store.Provision(ctx, adminRef, tenant, partner, token); err != nil {
			t.Fatal(err)
		}
		secret, err := secure.ReadSecret(token, 64)
		if err != nil {
			t.Fatal(err)
		}
		defer secret.Close()
		return store.Scope{Tenant: tenant, Partner: partner, TokenHash: secure.Digest(secret.Bytes)}
	}
	trial, customer := enroll(), enroll()
	limit := func(want error, args ...string) (out bytes.Buffer) {
		t.Helper()
		err := runStorageLimit(ctx, append([]string{"--admin-dsn-file", adminRef}, args...), &out, io.Discard)
		if !errors.Is(err, want) || want == nil && err != nil {
			t.Fatal(args, err)
		}
		return out
	}
	send := func(scope store.Scope, size int) error {
		body := make([]byte, size)
		_, _, err := service.Accept(ctx, scope, secure.NewID(), int64(size), secure.Digest(body), bytes.NewReader(body))
		return err
	}
	limit(nil, "--tenant", trial.Tenant, "--max-bytes", "300000")

	var logs bytes.Buffer
	end := tendStore(ctx, db, disk, slog.New(slog.NewJSONHandler(&logs, nil)))
	ended := false
	t.Cleanup(func() {
		if !ended {
			end()
		}
	})
	if err = send(trial, 200000); err != nil {
		t.Fatal(err)
	}
	if err = send(trial, 200000); !errors.Is(err, custody.ErrTenantCapacity) {
		t.Fatal("past its own limit", err)
	}
	for range 3 {
		if err = send(customer, 200000); err != nil {
			t.Fatal("another tenant pays for it", err)
		}
	}
	reaches := func(what string, done func() bool) {
		t.Helper()
		for began := time.Now(); !done(); time.Sleep(time.Second) {
			if time.Since(began) > 90*time.Second {
				t.Fatal(what, "did not reach the running server")
			}
		}
	}
	limit(nil, "--tenant", trial.Tenant, "--max-bytes", "500000", "--max-objects", "2")
	reaches("a larger limit", func() bool { return send(trial, 200000) == nil })
	if err = send(trial, 0); !errors.Is(err, custody.ErrTenantCapacity) {
		t.Fatal("a third file", err)
	}
	var report storageTenants
	var out bytes.Buffer
	if err = runStorageTenants(ctx, []string{"--storage", storage, "--max-stored-bytes", "67108864"}, &out, io.Discard); err != nil {
		t.Fatal(err)
	}
	// The database may know other tenants with limits, who store nothing here.
	if err = json.Unmarshal(out.Bytes(), &report); err != nil || len(report.Tenants) < 2 ||
		report.Tenants[0] != (custody.TenantUse{Tenant: customer.Tenant, Bytes: 600000, Objects: 3}) ||
		report.Tenants[1] != (custody.TenantUse{Tenant: trial.Tenant, Bytes: 400000, Objects: 2, MaxBytes: 500000, MaxObjects: 2}) {
		t.Fatalf("%v %s", err, out.Bytes())
	}
	limit(nil, "--tenant", trial.Tenant, "--remove")
	reaches("the removal", func() bool { return send(trial, 200000) == nil })
	end()
	ended = true
	if n := bytes.Count(logs.Bytes(), []byte(`"storage_limits_changed"`)); n != 3 || bytes.Contains(logs.Bytes(), []byte("storage_limits_failed")) {
		t.Fatalf("%d changes: %s", n, logs.Bytes())
	}

	// What was set, by whom and when, stays. The same again adds nothing.
	limit(nil, "--tenant", trial.Tenant, "--remove")
	var history struct {
		Limits []store.StorageLimit `json:"limits"`
	}
	shown := limit(nil, "--tenant", trial.Tenant)
	if err = json.Unmarshal(shown.Bytes(), &history); err != nil || len(history.Limits) != 3 || history.Limits[0].Revision != 3 || history.Limits[0].MaxBytes != nil ||
		*history.Limits[1].MaxObjects != 2 || *history.Limits[2].MaxBytes != 300000 || history.Limits[2].MaxObjects != nil || history.Limits[2].SetBy == "" || history.Limits[2].SetAt.IsZero() {
		t.Fatalf("%v %s", err, shown.Bytes())
	}
	limit(store.ErrNotFound, "--tenant", secure.NewID(), "--max-bytes", "1")
	limit(store.ErrNotFound, "--tenant", secure.NewID())
	limit(store.ErrStorageLimitInput, "--tenant", trial.Tenant, "--max-bytes", "0")
	limit(store.ErrStorageLimitInput, "--tenant", trial.Tenant, "--max-bytes", "5", "--remove")
	limit(store.ErrStorageLimitInput, "--tenant", "somebody", "--max-bytes", "5")
	if err = runStorageLimit(ctx, []string{"--admin-dsn-file", runtimeRef, "--tenant", trial.Tenant, "--max-bytes", "5"}, io.Discard, io.Discard); !errors.Is(err, store.ErrForbidden) {
		t.Fatal("the server's own role set a limit", err)
	}

	// Every tenant's rows are its own, also for the role that serves them all.
	limit(nil, "--tenant", customer.Tenant, "--max-bytes", "9000000")
	defer limit(nil, "--tenant", customer.Tenant, "--remove")
	x, err := db.Begin(ctx, trial)
	if err != nil {
		t.Fatal(err)
	}
	defer x.Tx.Rollback(ctx)
	var visible, foreign int
	if err = x.Tx.QueryRow(ctx, `SELECT count(*),count(*) FILTER(WHERE tenant_id<>$1) FROM tenant_storage_limits`, trial.Tenant).Scan(&visible, &foreign); err != nil || visible != 3 || foreign != 0 {
		t.Fatal("rows a tenant sees", visible, foreign, err)
	}
	if _, err = x.Tx.Exec(ctx, `INSERT INTO tenant_storage_limits(tenant_id,revision,max_bytes,set_by,set_at) VALUES($1,4,1,'x',now())`, trial.Tenant); err == nil {
		t.Fatal("a server changed a limit")
	}
	_ = x.Tx.Rollback(ctx)
	reference, err := secure.ReadSecret(adminRef, 4096)
	if err != nil {
		t.Fatal(err)
	}
	admin, err := pgx.Connect(ctx, string(reference.Bytes))
	reference.Close()
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close(ctx)
	for _, forbidden := range []string{
		`UPDATE tenant_storage_limits SET max_bytes=1`, `DELETE FROM tenant_storage_limits`, `TRUNCATE tenant_storage_limits`,
		`INSERT INTO tenant_storage_limits(tenant_id,revision,max_bytes,set_by,set_at) VALUES('` + trial.Tenant + `',9,1,'x',now())`,
	} {
		if _, err = admin.Exec(ctx, forbidden); err == nil {
			t.Fatal("allowed:", forbidden)
		}
	}
}

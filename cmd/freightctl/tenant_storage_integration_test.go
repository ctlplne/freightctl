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

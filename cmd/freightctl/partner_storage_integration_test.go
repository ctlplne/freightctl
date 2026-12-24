//go:build integration

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/api"
	"github.com/ctlplne/freightctl/internal/audit"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/store"
)

// TestOnePartnerHasAStorageLimit: a tenant administrator sees over HTTPS what
// the tenant and its partners store, limits one partner, and that partner is
// refused by name at its limit from the next file on, while the tenant's
// other partner goes on. A second server on the same storage enforces it
// too. One rule then holds for every partner without a limit of its own. The command line shows and changes the same limit. A partner can do
// neither.
func TestOnePartnerHasAStorageLimit(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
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
	open := func() *custody.Service {
		disk, err := custody.OpenExisting(storage)
		if errors.Is(err, os.ErrNotExist) {
			disk, err = custody.Open(storage)
		}
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { disk.Close() })
		return &custody.Service{DB: db, Disk: disk, MaxFile: 1 << 20, MaxStored: 64 << 20}
	}
	service, neighbour := open(), open()
	server := httptest.NewTLSServer(api.New(service, &audit.Service{DB: db}))
	t.Cleanup(server.Close)
	ca := filepath.Join(dir, "ca.pem")
	if err = os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	credential := func(name string) (path, value string) {
		t.Helper()
		path = filepath.Join(dir, name+".token")
		if err := secure.WriteToken(path); err != nil {
			t.Fatal(err)
		}
		secret, err := secure.ReadSecret(path, 64)
		if err != nil {
			t.Fatal(err)
		}
		defer secret.Close()
		return path, string(secret.Bytes)
	}
	managerFile, managerToken := credential("manager")
	manager := store.Scope{Tenant: secure.NewID(), Partner: secure.NewID(), TokenHash: secure.Digest([]byte(managerToken))}
	if err = store.Provision(ctx, adminRef, manager.Tenant, manager.Partner, managerFile); err != nil {
		t.Fatal(err)
	}
	identity, err := db.Identity(ctx, manager)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = store.AdministerTenant(ctx, adminRef, manager.Tenant, manager.Partner, "grant", store.TenantAdminCommand{Operation: "grant", Actor: identity.Actor, ExpectedAuthority: identity.AuthorityRevision}); err != nil {
		t.Fatal(err)
	}
	partnerFile, partnerToken := credential("payroll")
	c := store.PartnerCommand{ExpectedAuthority: 1, ExpectedTenant: 1, Partner: secure.NewID(), Admin: secure.NewID(), Label: "Payroll", AdminLabel: "Its administrator",
		Credential: secure.Digest([]byte(partnerToken)), Permissions: slices.Clone(store.DefaultPermissions)}
	if _, err = db.RegisterPartner(ctx, manager, "enroll", c); err != nil {
		t.Fatal(err)
	}

	call := func(token, partner, method, path, key, body string, want int) []byte {
		t.Helper()
		r, err := http.NewRequestWithContext(ctx, method, server.URL+"/v1/tenants/"+manager.Tenant+"/partners/"+partner+"/partner-directory"+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Authorization", "Bearer "+token)
		if body != "" {
			r.Header.Set("Content-Type", "application/json")
		}
		if key != "" {
			r.Header.Set("Idempotency-Key", key)
		}
		answer, err := server.Client().Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer answer.Body.Close()
		raw, err := io.ReadAll(answer.Body)
		if err != nil || answer.StatusCode != want {
			t.Fatalf("%s %s: %d %s %v", method, path, answer.StatusCode, raw, err)
		}
		return raw
	}
	refused := func(raw []byte, code string) {
		t.Helper()
		if string(bytes.TrimSpace(raw)) != `{"error":"`+code+`"}` {
			t.Fatalf("%s, not %s", raw, code)
		}
	}
	read := func(raw []byte) (page custody.PartnerStoragePage, payroll custody.PartnerStorage) {
		t.Helper()
		if err := json.Unmarshal(raw, &page); err != nil || len(page.Partners) != 2 {
			t.Fatalf("%v %s", err, raw)
		}
		for _, p := range page.Partners {
			if p.ID == c.Partner {
				payroll = p
			}
		}
		return page, payroll
	}
	send := func(partner, token, files string) *loadReport {
		t.Helper()
		var out bytes.Buffer
		runErr := runTransferLoad([]string{"--url", server.URL, "--tenant", manager.Tenant, "--partner", partner, "--token-file", token, "--ca-file", ca,
			"--timeout", "2m", "--files", files, "--size-bytes", "100000", "--concurrency", "2", "--delete=false"}, &out)
		var r loadReport
		if err := json.Unmarshal(out.Bytes(), &r); err != nil {
			t.Fatal(err, runErr)
		}
		return &r
	}
	target := "/" + c.Partner + "/storage-limit"

	if r := send(c.Partner, partnerFile, "2"); r.Completed != 2 {
		t.Fatalf("before any limit: %+v", r)
	}
	page, payroll := read(call(managerToken, manager.Partner, "GET", "/storage", "", "", 200))
	if payroll.Label != "Payroll" || payroll.Limit != nil || *payroll.Use.Bytes != 200000 || *payroll.Use.Objects != 2 || *page.Tenant.Bytes != 200000 || page.MaxBytes != nil || page.MaxObjects != nil {
		t.Fatalf("%+v %+v", page, payroll)
	}
	refused(call(partnerToken, c.Partner, "GET", "/storage", "", "", 403), "permission_denied")
	refused(call(partnerToken, c.Partner, "PUT", target, "k", `{"expected_revision":0,"max_bytes":900000}`, 403), "permission_denied")
	for _, wrong := range []struct{ path, key, body string }{
		{target, "", `{"expected_revision":0,"max_bytes":5}`}, {target, "k", `{"expected_revision":0,"max_bytes":0}`}, {target, "k", `{"expected_revision":0,"max_gigabytes":5}`},
		{"/somebody/storage-limit", "k", `{"expected_revision":0,"max_bytes":5}`},
	} {
		refused(call(managerToken, manager.Partner, "PUT", wrong.path, wrong.key, wrong.body, 400), "invalid_storage_limit")
	}
	refused(call(managerToken, manager.Partner, "GET", "/storage?limit=many", "", "", 400), "invalid_storage_limit")
	refused(call(managerToken, manager.Partner, "PUT", "/"+secure.NewID()+"/storage-limit", "k", `{"expected_revision":0,"max_bytes":5}`, 404), "not_found")

	// From the next file on, and for whoever stores files here.
	var limit store.PartnerStorageLimit
	if err = json.Unmarshal(call(managerToken, manager.Partner, "PUT", target, "first", `{"expected_revision":0,"max_bytes":300000}`, 200), &limit); err != nil || limit.Revision != 1 || limit.SetBy != identity.Actor {
		t.Fatalf("%+v %v", limit, err)
	}
	if r := send(c.Partner, partnerFile, "4"); r.Completed != 1 || r.Refusals["partner_storage_quota_reached"] != 3 || r.Failed != 0 {
		t.Fatalf("a partner at its limit: %+v", r)
	}
	body := make([]byte, 1000)
	payrollScope := store.Scope{Tenant: manager.Tenant, Partner: c.Partner, TokenHash: c.Credential}
	if _, _, err = neighbour.Accept(ctx, payrollScope, "neighbour", int64(len(body)), secure.Digest(body), bytes.NewReader(body)); !errors.Is(err, custody.ErrPartnerCapacity) {
		t.Fatal("another server on the same storage", err)
	}
	if r := send(manager.Partner, managerFile, "4"); r.Completed != 4 {
		t.Fatalf("another partner pays for it: %+v", r)
	}
	refused(call(managerToken, manager.Partner, "PUT", target, "late", `{"expected_revision":0,"max_bytes":900000}`, 409), "revision_conflict")
	refused(call(managerToken, manager.Partner, "PUT", target, "first", `{"expected_revision":0,"max_bytes":900000}`, 409), "idempotency_conflict")
	page, payroll = read(call(managerToken, manager.Partner, "GET", "/storage", "", "", 200))
	if *payroll.Use.Bytes != 300000 || payroll.Limit == nil || *payroll.Limit.MaxBytes != 300000 || *page.Tenant.Bytes != 700000 || *page.Tenant.Objects != 7 {
		t.Fatalf("%+v %+v", page, payroll)
	}

	// The operator's limit for the tenant shows up beside it.
	if err = runStorageLimit(ctx, []string{"--admin-dsn-file", adminRef, "--tenant", manager.Tenant, "--max-bytes", "2000000"}, io.Discard, io.Discard); err != nil {
		t.Fatal(err)
	}
	end := tendStore(ctx, db, neighbour.Disk, slog.New(slog.DiscardHandler))
	end()
	if page, payroll = read(call(managerToken, manager.Partner, "GET", "/storage", "", "", 200)); page.MaxBytes == nil || *page.MaxBytes != 2000000 || page.MaxObjects != nil {
		t.Fatalf("the tenant's own limit: %+v", page)
	}

	// The command line does the same, and a running server follows it.
	flags := []string{"--tenant", manager.Tenant, "--partner", manager.Partner, "--token-file", managerFile, "--dsn-file", runtimeRef}
	command := func(name string, more ...string) ([]byte, error) {
		var out bytes.Buffer
		err := runPartnerStorage(name, append(slices.Clone(flags), more...), &out, io.Discard)
		return out.Bytes(), err
	}
	shown, err := command("partner-storage", "--storage", storage, "--max-stored-bytes", "67108864")
	if err != nil {
		t.Fatal(err)
	}
	if want := call(managerToken, manager.Partner, "GET", "/storage", "", "", 200); !bytes.Equal(bytes.TrimSpace(shown), bytes.TrimSpace(want)) {
		t.Fatalf("the command line shows %s, the server %s", shown, want)
	}
	if _, err = command("partner-storage-limit", "--target-partner", c.Partner, "--expected-revision", "1", "--idempotency-key", "lift"); err != nil {
		t.Fatal(err)
	}
	if _, payroll = read(call(managerToken, manager.Partner, "GET", "/storage", "", "", 200)); payroll.Limit == nil || payroll.Limit.Revision != 2 || payroll.Limit.MaxBytes != nil || payroll.Limit.MaxObjects != nil {
		t.Fatalf("%+v", payroll.Limit)
	}
	end = tendStore(ctx, db, neighbour.Disk, slog.New(slog.DiscardHandler))
	end()
	if r := send(c.Partner, partnerFile, "2"); r.Completed != 2 {
		t.Fatalf("a limit that was taken back: %+v", r)
	}

	// One rule for everybody: Payroll, whose own limit was taken back, holds
	// 500,000 bytes and gets no more; a limit of its own lets it go on.
	const rule = "/storage-rule"
	refused(call(partnerToken, c.Partner, "PUT", rule, "k", `{"expected_revision":0,"max_bytes":900000}`, 403), "permission_denied")
	refused(call(managerToken, manager.Partner, "PUT", rule, "", `{"expected_revision":0,"max_bytes":5}`, 400), "invalid_storage_limit")
	if page, _ = read(call(managerToken, manager.Partner, "GET", "/storage", "", "", 200)); page.Rule != nil {
		t.Fatalf("a rule nobody made: %+v", page.Rule)
	}
	if err = json.Unmarshal(call(managerToken, manager.Partner, "PUT", rule, "rule", `{"expected_revision":0,"max_bytes":600000}`, 200), &limit); err != nil || limit.Revision != 1 || limit.SetBy != identity.Actor {
		t.Fatalf("%+v %v", limit, err)
	}
	refused(call(managerToken, manager.Partner, "PUT", rule, "late", `{"expected_revision":0,"max_bytes":900000}`, 409), "revision_conflict")
	if r := send(c.Partner, partnerFile, "3"); r.Completed != 1 || r.Refusals["partner_storage_quota_reached"] != 2 {
		t.Fatalf("a partner at the rule for everybody: %+v", r)
	}
	if r := send(manager.Partner, managerFile, "3"); r.Completed != 2 || r.Refusals["partner_storage_quota_reached"] != 1 {
		t.Fatalf("the rule holds for the administrator's own partner too: %+v", r)
	}
	if page, payroll = read(call(managerToken, manager.Partner, "GET", "/storage", "", "", 200)); page.Rule == nil || *page.Rule.MaxBytes != 600000 || payroll.Limit.MaxBytes != nil {
		t.Fatalf("%+v %+v", page.Rule, payroll.Limit)
	}
	call(managerToken, manager.Partner, "PUT", target, "exception", `{"expected_revision":2,"max_bytes":700000}`, 200)
	if r := send(c.Partner, partnerFile, "2"); r.Completed != 1 || r.Refusals["partner_storage_quota_reached"] != 1 {
		t.Fatalf("a limit of its own replaces the rule: %+v", r)
	}
	if shown, err = command("partner-storage-limit", "--every-partner", "--max-objects", "900", "--expected-revision", "1", "--idempotency-key", "rule-2"); err != nil {
		t.Fatal(err)
	}
	limit = store.PartnerStorageLimit{}
	if err = json.Unmarshal(shown, &limit); err != nil || limit.Revision != 2 || limit.MaxBytes != nil || *limit.MaxObjects != 900 {
		t.Fatalf("%s %v", shown, err)
	}
	for _, unclear := range [][]string{{"--every-partner", "--target-partner", c.Partner}, {}} {
		if _, err = command("partner-storage-limit", append(unclear, "--max-bytes", "5", "--expected-revision", "2", "--idempotency-key", "unclear")...); !errors.Is(err, store.ErrPartnerStorageInput) {
			t.Fatal(unclear, err)
		}
	}
	if _, err = command("partner-storage-limit", "--target-partner", c.Partner, "--max-bytes", "0", "--expected-revision", "2", "--idempotency-key", "zero"); !errors.Is(err, store.ErrPartnerStorageInput) {
		t.Fatal(err)
	}
}

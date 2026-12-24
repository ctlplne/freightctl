//go:build integration

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/api"
	"github.com/ctlplne/freightctl/internal/audit"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/notify"
	"github.com/ctlplne/freightctl/internal/store"
)

// TestAttentionWarnsBeforeStorageIsFull: from 80 percent of a limit on, a
// tenant administrator finds the partner, and the tenant itself, in Attention
// over HTTPS, as counts in its metrics, on the command line and in a mailed
// digest. A partner's own administrator finds that partner alone, and other
// accounts are told that the section is hidden. A command that was not told
// where the storage is says it did not check, and never that all is well.
func TestAttentionWarnsBeforeStorageIsFull(t *testing.T) {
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
	disk, err := custody.Open(storage)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { disk.Close() })
	service := &custody.Service{DB: db, Disk: disk, MaxFile: 1 << 20, MaxStored: 64 << 20}
	server := httptest.NewTLSServer(api.New(service, &audit.Service{DB: db}))
	t.Cleanup(server.Close)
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
	enroll := func(label string, size int) (store.Scope, string) {
		t.Helper()
		_, token := credential(label)
		c := store.PartnerCommand{ExpectedAuthority: 1, ExpectedTenant: 1, Partner: secure.NewID(), Admin: secure.NewID(), Label: label, AdminLabel: "Its administrator",
			Credential: secure.Digest([]byte(token)), Permissions: slices.Clone(store.DefaultPermissions)}
		if _, err := db.RegisterPartner(ctx, manager, "enroll-"+label, c); err != nil {
			t.Fatal(err)
		}
		scope := store.Scope{Tenant: manager.Tenant, Partner: c.Partner, TokenHash: c.Credential}
		body := make([]byte, size)
		if _, _, err := service.Accept(ctx, scope, "first", int64(size), secure.Digest(body), bytes.NewReader(body)); err != nil {
			t.Fatal(err)
		}
		return scope, token
	}
	payroll, payrollToken := enroll("Payroll", 170000)
	bulk, bulkToken := enroll("Bulk", 100000)
	readerFile, readerToken := credential("reader")
	if _, err = db.ChangeAccount(ctx, manager, "reader", store.AccountCommand{Operation: "create", ID: secure.NewID(), CredentialHash: secure.Digest([]byte(readerToken)),
		Policy: &store.AccountPolicy{Label: "reader", Root: "/", Permissions: []string{"read", "list"}}}); err != nil {
		t.Fatal(err)
	}

	get := func(token, partner, path string) []byte {
		t.Helper()
		r, err := http.NewRequestWithContext(ctx, "GET", server.URL+"/v1/tenants/"+manager.Tenant+"/partners/"+partner+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Authorization", "Bearer "+token)
		answer, err := server.Client().Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer answer.Body.Close()
		raw, err := io.ReadAll(answer.Body)
		if err != nil || answer.StatusCode != 200 {
			t.Fatalf("%s: %d %s %v", path, answer.StatusCode, raw, err)
		}
		return raw
	}
	section := func(raw []byte) store.AttentionSection {
		t.Helper()
		var a store.Attention
		if err := json.Unmarshal(raw, &a); err != nil || len(a.Sections) != 12 || a.Sections[11].Kind != store.StorageNearLimit {
			t.Fatalf("%v %s", err, raw)
		}
		for i := range a.Sections[11].Items {
			if item := &a.Sections[11].Items[i]; !item.At.Equal(a.ObservedAt) {
				t.Fatal("counted at another time", item.At)
			} else {
				item.At = time.Time{}
			}
		}
		return a.Sections[11]
	}
	sees := func(say string, raw []byte, visible bool, want ...store.AttentionItem) {
		t.Helper()
		if s := section(raw); s.Visible != visible || s.Truncated || len(s.Items) != len(want) || len(want) > 0 && !reflect.DeepEqual(s.Items, want) {
			t.Fatalf("%s: %+v", say, s)
		}
	}
	limit := func(partner, key string, bytes, objects *int64) {
		t.Helper()
		if _, err := service.SetPartnerStorage(ctx, manager, key, partner, store.PartnerStorageCommand{MaxBytes: bytes, MaxObjects: objects}); err != nil {
			t.Fatal(err)
		}
	}
	number := func(n int64) *int64 { return &n }

	sees("before any limit", get(managerToken, manager.Partner, "/attention"), true)
	limit(payroll.Partner, "payroll", number(200000), nil)
	limit(bulk.Partner, "bulk", nil, number(1))
	if err = runStorageLimit(ctx, []string{"--admin-dsn-file", adminRef, "--tenant", manager.Tenant, "--max-bytes", "300000"}, io.Discard, io.Discard); err != nil {
		t.Fatal(err)
	}
	if _, err = custody.ApplyLimits(ctx, db, disk); err != nil {
		t.Fatal(err)
	}
	full := store.AttentionItem{ResourceID: bulk.Partner, Label: "Bulk", Detail: "full: all of the files the partner may store"}
	whole := store.AttentionItem{ResourceID: manager.Tenant, Detail: "near_limit: 90 percent of the bytes the tenant may store"}
	near := store.AttentionItem{ResourceID: payroll.Partner, Label: "Payroll", Detail: "near_limit: 85 percent of the bytes the partner may store"}
	sees("a tenant administrator", get(managerToken, manager.Partner, "/attention"), true, full, whole, near)
	own := near
	own.Label = ""
	sees("the partner's own administrator", get(payrollToken, payroll.Partner, "/attention"), true, own)
	if raw := get(payrollToken, payroll.Partner, "/attention"); bytes.Contains(raw, []byte(bulk.Partner)) || bytes.Contains(raw, []byte("tenant may")) {
		t.Fatalf("a partner reads about the others: %s", raw)
	}
	own = full
	own.Label = ""
	sees("the other partner's", get(bulkToken, bulk.Partner, "/attention"), true, own)
	sees("an account that administers nothing", get(readerToken, manager.Partner, "/attention"), false)
	metrics := string(get(managerToken, manager.Partner, "/attention/metrics"))
	for _, want := range []string{`freightctl_attention_visible{kind="storage_near_limit"} 1`, `freightctl_attention_items{kind="storage_near_limit",state="full"} 1`, `freightctl_attention_items{kind="storage_near_limit",state="near_limit"} 2`} {
		if !strings.Contains(metrics, want+"\n") {
			t.Fatalf("no %s in\n%s", want, metrics)
		}
	}
	if strings.Contains(metrics, payroll.Partner) || strings.Contains(metrics, "Payroll") {
		t.Fatal("the metrics name a partner")
	}

	// The command line reads the same from the storage it is told of.
	command := func(token, storage string) (out, say string) {
		t.Helper()
		var stdout, stderr bytes.Buffer
		if err := runAttention(ctx, auditHistoryOptions{DSN: runtimeRef, Token: token, Tenant: manager.Tenant, Partner: manager.Partner}, 24*time.Hour, storage, service.MaxStored, &stdout, &stderr); err != nil {
			t.Fatal(err)
		}
		return stdout.String(), stderr.String()
	}
	out, say := command(managerFile, storage)
	if sees("the command line", []byte(out), true, full, whole, near); say != "" {
		t.Fatal(say)
	}
	out, say = command(managerFile, "")
	if sees("without the storage", []byte(out), false); !strings.Contains(say, "--storage") {
		t.Fatal("it does not say what it left out", say)
	}
	if out, say = command(readerFile, ""); say != "" {
		t.Fatal("told somebody who may not see it anyway", say)
	}
	sees("a reader on the command line", []byte(out), false)

	// A mailed digest that names the section. The worker that was not told
	// of the storage records that it could not check, and mails nothing.
	mail := &store.NotificationMail{Address: "127.0.0.1:2525", ServerName: "relay.freightctl.test", CAReference: "/etc/freightctl/relay-ca.pem", CASHA256: strings.Repeat("a", 64),
		From: "freightctl@corp.example", To: "ops@partner.example"}
	digest := func(sections ...string) string {
		t.Helper()
		d, err := db.CreateAttentionDigest(ctx, manager, store.AttentionDigestInput{ID: secure.NewID(), Mail: mail, HorizonSeconds: 86400, EverySeconds: 86400, Sections: sections})
		if err != nil {
			t.Fatal(err)
		}
		return d.ID
	}
	worker := func(more ...string) (string, string) {
		t.Helper()
		var stdout, stderr bytes.Buffer
		if err := runAttentionDigests("attention-digest-worker", append([]string{"-dsn-file", runtimeRef, "-token-file", managerFile, "-tenant", manager.Tenant, "-partner", manager.Partner, "-once"}, more...), &stdout, &stderr); err != nil {
			t.Fatal(err)
		}
		return stdout.String(), stderr.String()
	}
	blind := digest(store.StorageNearLimit)
	if out, say = worker(); !strings.Contains(out, `"Retried":1`) || !strings.Contains(out, `"Empty":0`) || !strings.Contains(say, "--storage") {
		t.Fatal("a worker that cannot check", out, say)
	}
	list, err := db.AttentionDigests(ctx, manager)
	if err != nil || len(list) != 1 || len(list[0].Runs) != 1 || list[0].Runs[0].LastError == nil || *list[0].Runs[0].LastError != "attention_unavailable" {
		t.Fatalf("%+v %v", list, err)
	}
	if err = db.RevokeAttentionDigest(ctx, manager, blind); err != nil {
		t.Fatal(err)
	}
	digest(store.StorageNearLimit)
	var sent []string
	w := &notify.DigestWorker{DB: db, Scope: manager, Attention: service.Attention, Send: func(_ context.Context, _ *store.NotificationMail, message func(time.Time) []byte) (int, error) {
		sent = append(sent, string(message(time.Now())))
		return 250, nil
	}}
	if _, err = w.Once(ctx); err != nil || len(sent) != 1 || !strings.Contains(sent[0], "Storage nearly full: 3\r\n") || strings.Contains(sent[0], "Payroll") || strings.Contains(sent[0], payroll.Partner) {
		t.Fatal(sent, err)
	}

	// With room again there is nothing to do, and the worker that can check
	// the storage says so without a mail.
	lift := func(partner, key string) {
		t.Helper()
		if _, err := service.SetPartnerStorage(ctx, manager, key, partner, store.PartnerStorageCommand{ExpectedRevision: 1}); err != nil {
			t.Fatal(err)
		}
	}
	lift(payroll.Partner, "lift-payroll")
	lift(bulk.Partner, "lift-bulk")
	sees("only the tenant's own", get(managerToken, manager.Partner, "/attention"), true, whole)
	sees("the partner has no limit", get(payrollToken, payroll.Partner, "/attention"), true)
	if err = runStorageLimit(ctx, []string{"--admin-dsn-file", adminRef, "--tenant", manager.Tenant, "--remove"}, io.Discard, io.Discard); err != nil {
		t.Fatal(err)
	}
	if _, err = custody.ApplyLimits(ctx, db, disk); err != nil {
		t.Fatal(err)
	}
	digest(store.StorageNearLimit)
	if out, say = worker("-storage", storage, "-max-stored-bytes", "67108864"); !strings.Contains(out, `"Empty":1`) || strings.Contains(say, "--storage") {
		t.Fatal("a worker that can check", out, say)
	}

	// The list is short and says when there is more.
	var many []custody.TenantLimit
	for range store.AttentionItems + 1 {
		l := custody.TenantLimit{Tenant: manager.Tenant, Partner: secure.NewID(), Bytes: 10}
		if err = disk.Stage(custody.Name(l.Tenant, l.Partner, secure.NewID()), bytes.NewReader(make([]byte, 10)), 10, secure.Digest(make([]byte, 10)), service.MaxStored); err != nil {
			t.Fatal(err)
		}
		many = append(many, l)
	}
	if _, err = disk.SetTenantLimits(many); err != nil {
		t.Fatal(err)
	}
	if s := section(get(managerToken, manager.Partner, "/attention")); !s.Visible || !s.Truncated || len(s.Items) != store.AttentionItems {
		t.Fatalf("a long list: %+v", s)
	}

	// Storage that cannot be read hides this section and no other.
	gone, err := custody.OpenExisting(storage)
	if err != nil {
		t.Fatal(err)
	}
	gone.Close()
	a, err := (&custody.Service{DB: db, Disk: gone, MaxStored: service.MaxStored}).Attention(ctx, manager, 24*time.Hour)
	if err != nil || len(a.Sections) != 12 || a.Sections[11].Visible || len(a.Sections[11].Items) != 0 || !a.Sections[0].Visible {
		t.Fatalf("storage that cannot be read: %+v %v", a, err)
	}
}

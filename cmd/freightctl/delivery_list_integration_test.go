//go:build integration

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/delivery"
	"github.com/ctlplne/freightctl/internal/store"
)

// TestDeliveryListCLIPrintsTheCallersOwnDeliveries runs delivery-list on
// real PostgreSQL: it prints, page by page with --delivery-after and
// --delivery-limit, exactly the page GET outbound-deliveries answers for
// the same account, and refuses a limit outside 1 to 100.
func TestDeliveryListCLIPrintsTheCallersOwnDeliveries(t *testing.T) {
	ctx := context.Background()
	adminRef, runtimeRef := os.Getenv("FREIGHTCTL_TEST_ADMIN_FILE"), os.Getenv("FREIGHTCTL_TEST_RUNTIME_FILE")
	if adminRef == "" || runtimeRef == "" {
		t.Fatal("real PostgreSQL references are required")
	}
	dir := privateCLIDirectory(t)
	token := filepath.Join(dir, "operator.token")
	if err := secure.WriteToken(token); err != nil {
		t.Fatal(err)
	}
	scope := store.Scope{Tenant: secure.NewID(), Partner: secure.NewID()}
	if err := store.Provision(ctx, adminRef, scope.Tenant, scope.Partner, token); err != nil {
		t.Fatal(err)
	}
	secret, err := secure.ReadSecret(token, 64)
	if err != nil {
		t.Fatal(err)
	}
	scope.TokenHash = secure.Digest(secret.Bytes)
	secret.Close()
	db, err := store.Open(ctx, runtimeRef)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Pool.Close()
	disk, err := custody.Open(filepath.Join(t.TempDir(), "custody"))
	if err != nil {
		t.Fatal(err)
	}
	defer disk.Close()
	service := &custody.Service{DB: db, Disk: disk, MaxFile: 1 << 20, MaxStored: 16 << 20}
	hostPub, key, keyPub := filepath.Join(dir, "host.pub"), filepath.Join(dir, "key"), filepath.Join(dir, "key.pub")
	if err = secure.GenerateSSHHostIdentity(filepath.Join(dir, "host"), hostPub); err != nil {
		t.Fatal(err)
	}
	if err = secure.GenerateSSHHostIdentity(key, keyPub); err != nil {
		t.Fatal(err)
	}
	data := []byte("account;amount\n0001;10\n")
	file, _, err := service.Accept(ctx, scope, "delivery-list-cli-source", int64(len(data)), secure.Digest(data), bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	engine := &delivery.Service{Custody: service}
	for _, name := range []string{"first.csv", "second.csv"} {
		if _, err = engine.Create(ctx, scope, "delivery-list-cli-"+name, delivery.Request{FileID: file.ID, Address: "127.0.0.1:9", User: "receiver", Directory: "/inbox",
			Filename: name, HostPublicFile: hostPub, KeyFile: key, KeyPublicFile: keyPub}); err != nil {
			t.Fatal(err)
		}
	}
	page := func(after string) []byte {
		t.Helper()
		var out bytes.Buffer
		if err := runDeliveryList(ctx, runtimeRef, token, scope.Tenant, scope.Partner, after, "", 1, &out); err != nil {
			t.Fatal("delivery-list", err)
		}
		want, err := engine.Deliveries(ctx, scope, after, 1)
		if err != nil {
			t.Fatal(err)
		}
		expected, err := json.Marshal(want)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(bytes.TrimSpace(out.Bytes()), expected) {
			t.Fatalf("delivery-list printed %s, want %s", out.Bytes(), expected)
		}
		return out.Bytes()
	}
	var first delivery.DeliveryPage
	if err = json.Unmarshal(page(""), &first); err != nil || len(first.Deliveries) != 1 || first.Next == "" {
		t.Fatalf("first page %+v %v", first, err)
	}
	var second delivery.DeliveryPage
	if err = json.Unmarshal(page(first.Next), &second); err != nil || len(second.Deliveries) != 1 || second.Next != "" || second.Deliveries[0].ID <= first.Deliveries[0].ID {
		t.Fatalf("second page %+v %v", second, err)
	}
	for _, limit := range []int{0, 101} {
		if err = runDeliveryList(ctx, runtimeRef, token, scope.Tenant, scope.Partner, "", "", limit, &bytes.Buffer{}); err == nil {
			t.Fatalf("delivery-list accepted limit %d", limit)
		}
	}
	// --delivery-state lists only deliveries in that state: both are drafts,
	// none is queued, and an unknown state is refused.
	for state, want := range map[string]int{"draft": 2, "queued": 0} {
		var out bytes.Buffer
		var filtered delivery.DeliveryPage
		if err = runDeliveryList(ctx, runtimeRef, token, scope.Tenant, scope.Partner, "", state, 50, &out); err != nil || json.Unmarshal(out.Bytes(), &filtered) != nil ||
			len(filtered.Deliveries) != want || filtered.Next != "" {
			t.Fatalf("delivery-list --delivery-state %s: %v %s", state, err, out.Bytes())
		}
		for _, d := range filtered.Deliveries {
			if d.State != state {
				t.Fatalf("delivery-list --delivery-state %s listed a %s delivery", state, d.State)
			}
		}
	}
	if err = runDeliveryList(ctx, runtimeRef, token, scope.Tenant, scope.Partner, "", "held", 50, &bytes.Buffer{}); err == nil {
		t.Fatal("delivery-list accepted an unknown state")
	}
}

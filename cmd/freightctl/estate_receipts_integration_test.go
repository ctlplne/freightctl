//go:build integration && (linux || darwin)

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/delivery"
	"github.com/ctlplne/freightctl/internal/portability"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/ctlplne/freightctl/internal/workflow"
)

// TestEstateReceiptsExportKeepsEachDeliveryReceipt sends three files to a
// task-owned stock OpenSSH receiver through ordinary direct deliveries and
// leaves a fourth as a draft. estate-receipts-export then files the three
// receipts into estate archives two at a time: the first archive says
// where the next starts, the second holds the last receipt and says
// nothing follows, and the draft (which has no receipt) is in neither.
// Stock tar lists each archive in order, every member is byte for byte
// what delivery-receipt-export writes and matches the manifest's SHA-256,
// estate-verify passes and refuses a changed byte. estate-restore keeps
// every receipt as evidence and makes nothing, and refuses bindings for
// one. Another account's archive holds none of them.
func TestEstateReceiptsExportKeepsEachDeliveryReceipt(t *testing.T) {
	ctx := context.Background()
	adminRef, runtimeRef := os.Getenv("FREIGHTCTL_TEST_ADMIN_FILE"), os.Getenv("FREIGHTCTL_TEST_RUNTIME_FILE")
	if adminRef == "" || runtimeRef == "" {
		t.Fatal("real PostgreSQL references are required")
	}
	dir := privateCLIDirectory(t)
	db, err := store.Open(ctx, runtimeRef)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Pool.Close()
	storage := filepath.Join(t.TempDir(), "custody")
	disk, err := custody.Open(storage)
	if err != nil {
		t.Fatal(err)
	}
	defer disk.Close()
	service := &custody.Service{DB: db, Disk: disk, MaxFile: 1 << 20, MaxStored: 16 << 20}
	workspace := func(name string) (store.Scope, string) {
		t.Helper()
		token := filepath.Join(dir, name+".token")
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
		return scope, token
	}
	scope, token := workspace("receipts-source")
	key, keyPub := filepath.Join(dir, "client"), filepath.Join(dir, "client.pub")
	if err = secure.GenerateSSHHostIdentity(key, keyPub); err != nil {
		t.Fatal(err)
	}
	receiver := startStockSFTPReceiver(t, ctx, keyPub)
	engine := &delivery.Service{Custody: service}
	data := []byte("account;amount\n0001;10\n0002;20\n")
	file, _, err := service.Accept(ctx, scope, "receipts-source-file", int64(len(data)), secure.Digest(data), bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	create := func(name string) *store.Delivery {
		t.Helper()
		r, err := engine.Create(ctx, scope, "receipts-create-"+name, delivery.Request{FileID: file.ID, Address: receiver.address, User: receiver.user,
			Directory: receiver.inbox, Filename: name, HostPublicFile: receiver.hostPublic, KeyFile: key, KeyPublicFile: keyPub})
		if err != nil {
			t.Fatal(name, err)
		}
		return r.Delivery
	}
	sent := map[string]*store.Delivery{}
	for _, name := range []string{"one.csv", "two.csv", "three.csv"} {
		d := create(name)
		if _, err = engine.Command(ctx, scope, d.ID, "receipts-approve-"+name, "approve", d.DefinitionHash, d.Revision); err != nil {
			t.Fatal(name, err)
		}
		done, err := engine.Work(ctx, scope, d.ID)
		if err != nil || done.State != "succeeded" {
			t.Fatalf("%s was not delivered: %v %+v", name, err, done)
		}
		sent[d.ID] = done
	}
	draft := create("draft.csv")
	if arrived, err := os.ReadDir(receiver.inbox); err != nil || len(arrived) != 3 {
		t.Fatalf("the stock receiver holds %d files, want 3: %v", len(arrived), err)
	}
	ids := make([]string, 0, len(sent))
	for id := range sent {
		ids = append(ids, id)
	}
	slices.Sort(ids)

	export := func(scope store.Scope, token, name, after string, limit int) (string, estateReceiptsReceipt) {
		t.Helper()
		archive := filepath.Join(dir, name+".tar")
		var out bytes.Buffer
		if err := runEstateReceiptsExport(ctx, runtimeRef, token, scope.Tenant, scope.Partner, archive, after, "", false, limit, &out); err != nil {
			t.Fatal("estate-receipts-export", err)
		}
		var receipt estateReceiptsReceipt
		if err := json.Unmarshal(out.Bytes(), &receipt); err != nil {
			t.Fatal(err)
		}
		return archive, receipt
	}
	first, one := export(scope, token, "receipts-1", "", 2)
	second, two := export(scope, token, "receipts-2", one.Next, 2)
	if one.Members != 2 || one.Next != ids[1] || one.Kinds["delivery_receipt"] != 2 || one.BlockedByAccessChange ||
		two.Members != 1 || two.Next != "" || two.Kinds["delivery_receipt"] != 1 {
		t.Fatalf("two archives: %+v %+v", one, two)
	}
	// An archive that exactly fits the remaining receipts says nothing
	// follows.
	if _, all := export(scope, token, "receipts-all", "", 3); all.Members != 3 || all.Next != "" {
		t.Fatalf("one archive for all three: %+v", all)
	}
	for archive, want := range map[string][]string{first: ids[:2], second: ids[2:]} {
		listing, err := exec.Command("tar", "-tf", archive).Output()
		if err != nil {
			t.Fatal("stock tar", err)
		}
		names := strings.Fields(string(listing))
		expected := []string{"manifest.json"}
		for _, id := range want {
			expected = append(expected, "delivery-receipts/"+id+".json")
		}
		if !slices.Equal(names, expected) {
			t.Fatalf("%s lists %v, want %v", filepath.Base(archive), names, expected)
		}
		raw, err := exec.Command("tar", "-xOf", archive, "manifest.json").Output()
		if err != nil {
			t.Fatal(err)
		}
		var manifest portability.EstateManifest
		if err = json.Unmarshal(raw, &manifest); err != nil {
			t.Fatal(err)
		}
		for i, m := range manifest.Members {
			body, err := exec.Command("tar", "-xOf", archive, m.Name).Output()
			if err != nil {
				t.Fatal(err)
			}
			d := sent[want[i]]
			var single bytes.Buffer
			if _, err = engine.PreparePortableReceipt(ctx, scope, delivery.ReceiptReference{ID: d.ID, Revision: d.Revision, Hash: d.DefinitionHash}, &single); err != nil {
				t.Fatal(err)
			}
			if secure.Digest(body) != m.SHA256 || !bytes.Equal(body, single.Bytes()) {
				t.Fatalf("%s is not the delivery's own receipt", m.Name)
			}
			var receipt delivery.PortableReceipt
			if err = json.Unmarshal(body, &receipt); err != nil || receipt.Profile != delivery.PortableReceiptProfile || receipt.Source.ID != d.ID || receipt.Protocol != "sftp" {
				t.Fatalf("%s: %+v %v", m.Name, receipt, err)
			}
		}
		if err = runEstateVerify([]string{"-input", archive}, &bytes.Buffer{}, &bytes.Buffer{}); err != nil {
			t.Fatal("estate-verify", err)
		}
	}
	if bytes.Contains(mustRead(t, first), []byte(draft.ID)) || bytes.Contains(mustRead(t, second), []byte(draft.ID)) {
		t.Fatal("the draft delivery, which has no receipt, is in an archive")
	}
	changed := mustRead(t, second)
	at := bytes.Index(changed, []byte(`"observation"`))
	if at < 0 {
		t.Fatal("no observation in the archive")
	}
	changed[at+3] ^= 1
	tampered := filepath.Join(dir, "tampered.tar")
	if err = os.WriteFile(tampered, changed, 0o600); err != nil {
		t.Fatal(err)
	}
	if err = runEstateVerify([]string{"-input", tampered}, &bytes.Buffer{}, &bytes.Buffer{}); err == nil {
		t.Fatal("estate-verify accepted a changed receipt")
	}

	// In another workspace, the receipts are kept as evidence: nothing is
	// made, and a receipt takes no bindings.
	destination, destinationToken := workspace("receipts-destination")
	restore := func(bindings map[string]map[string]json.RawMessage) (*estateRestoreReport, error) {
		t.Helper()
		data, err := json.Marshal(estateBindings{Schema: 1, Estate: one.SHA256, Members: bindings, References: map[string]workflow.Reference{}})
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, "receipts-bindings.json")
		if err = os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		err = runEstateRestore([]string{"-tenant", destination.Tenant, "-partner", destination.Partner, "-token-file", destinationToken, "-dsn-file", runtimeRef,
			"-storage", storage, "-input", first, "-bindings-file", path}, &out)
		if out.Len() == 0 {
			return nil, err
		}
		var report estateRestoreReport
		if json.Unmarshal(out.Bytes(), &report) != nil {
			t.Fatalf("estate-restore report %s", out.Bytes())
		}
		return &report, err
	}
	report, err := restore(map[string]map[string]json.RawMessage{})
	if err != nil || report.Counts["kept"] != 2 || len(report.Counts) != 1 {
		t.Fatalf("estate-restore of receipts: %v %+v", err, report)
	}
	for _, m := range report.Members {
		if m.Kind != "delivery_receipt" || m.Outcome != "kept" || m.Destination != nil {
			t.Fatalf("receipt member %+v", m)
		}
	}
	if page, err := (&delivery.Service{Custody: service}).Deliveries(ctx, destination, "", 10); err != nil || len(page.Deliveries) != 0 {
		t.Fatalf("the restore made deliveries: %+v %v", page, err)
	}
	if _, err = restore(map[string]map[string]json.RawMessage{"delivery-receipts/" + ids[0] + ".json": {"id": json.RawMessage(`"x"`)}}); err == nil ||
		!strings.Contains(err.Error(), "take no bindings") {
		t.Fatal("a receipt took bindings", err)
	}
	// Another workspace's own receipts archive holds none of these.
	if _, other := export(destination, destinationToken, "receipts-other", "", 10); other.Members != 0 || other.Next != "" {
		t.Fatalf("another workspace exported %+v", other)
	}
	for _, limit := range []int{0, portability.MaxEstateMembers + 1} {
		if err = runEstateReceiptsExport(ctx, runtimeRef, token, scope.Tenant, scope.Partner, filepath.Join(dir, "bad.tar"), "", "", false, limit, &bytes.Buffer{}); err == nil {
			t.Fatalf("limit %d accepted", limit)
		}
	}
	if err = runEstateReceiptsExport(ctx, runtimeRef, token, scope.Tenant, scope.Partner, filepath.Join(dir, "bad.tar"), "not-a-uuid", "", false, 2, &bytes.Buffer{}); err == nil ||
		errors.Is(err, store.ErrNotFound) {
		t.Fatal("a malformed --delivery-after", err)
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

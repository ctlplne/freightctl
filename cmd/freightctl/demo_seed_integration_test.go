//go:build integration

package main

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"encoding/xml"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/store"
)

// TestDemoSeedPutsSafeSampleDataInItsOwnFolder: demo-seed writes the five
// fictional sample files into /demo through ordinary intake, each parsing
// as its format; running it again changes nothing; a folder that already
// holds other content is refused before anything is written there.
func TestDemoSeedPutsSafeSampleDataInItsOwnFolder(t *testing.T) {
	ctx := context.Background()
	adminRef, runtimeRef := os.Getenv("FREIGHTCTL_TEST_ADMIN_FILE"), os.Getenv("FREIGHTCTL_TEST_RUNTIME_FILE")
	if adminRef == "" || runtimeRef == "" {
		t.Fatal("real PostgreSQL references are required")
	}
	storage := filepath.Join(t.TempDir(), "custody")
	disk, err := custody.Open(storage)
	if err != nil {
		t.Fatal(err)
	}
	defer disk.Close()
	scope := store.Scope{Tenant: secure.NewID(), Partner: secure.NewID()}
	token := filepath.Join(t.TempDir(), "token")
	if err = secure.WriteToken(token); err != nil {
		t.Fatal(err)
	}
	if err = store.Provision(ctx, adminRef, scope.Tenant, scope.Partner, token); err != nil {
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
	service := &custody.Service{DB: db, Disk: disk, MaxFile: 1 << 20, MaxStored: 64 << 20}
	seed := func(root string) (map[string]string, error) {
		t.Helper()
		var out bytes.Buffer
		err := runDemoSeed([]string{"-tenant", scope.Tenant, "-partner", scope.Partner, "-token-file", token, "-dsn-file", runtimeRef, "-storage", storage, "-root", root}, &out, io.Discard)
		var report struct {
			Files []struct {
				Path    string `json:"path"`
				Outcome string `json:"outcome"`
			} `json:"files"`
		}
		outcomes := map[string]string{}
		if err == nil {
			if json.Unmarshal(out.Bytes(), &report) != nil {
				t.Fatalf("report %s", out.Bytes())
			}
			for _, f := range report.Files {
				outcomes[f.Path] = f.Outcome
			}
		}
		return outcomes, err
	}
	first, err := seed("/demo")
	if err != nil || len(first) != 5 {
		t.Fatalf("first seed: %v %v", first, err)
	}
	for p, o := range first {
		if o != "seeded" {
			t.Fatalf("%s: %s", p, o)
		}
	}
	read := func(p string) []byte {
		t.Helper()
		file, reader, err := service.OpenPathReader(ctx, scope, p)
		if err != nil {
			t.Fatal(p, err)
		}
		defer reader.Close()
		data, err := io.ReadAll(io.NewSectionReader(reader, 0, file.Size))
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	for _, sample := range demoSamples() {
		if got := read("/demo/" + sample.Path); !bytes.Equal(got, sample.Body) {
			t.Fatalf("%s seeded with other bytes", sample.Path)
		}
	}
	// Each sample is a well-formed file of its kind, and says it is made up.
	if rows, err := csv.NewReader(bytes.NewReader(read("/demo/invoices/2026-12.csv"))).ReadAll(); err != nil || len(rows) != 13 || rows[1][0] != "DEMO-1001" {
		t.Fatal("invoices", len(rows), err)
	}
	var order map[string]any
	if err = json.Unmarshal(read("/demo/orders/order-1001.json"), &order); err != nil || order["order"] != "DEMO-ORDER-1001" {
		t.Fatal("order", err)
	}
	var manifest struct {
		ID string `xml:"id,attr"`
	}
	if err = xml.Unmarshal(read("/demo/shipments/manifest-0001.xml"), &manifest); err != nil || manifest.ID != "DEMO-SHIP-0001" {
		t.Fatal("manifest", err)
	}
	for _, line := range strings.Split(strings.TrimSpace(string(read("/demo/remittance/remit-2026-12.txt"))), "\n") {
		if len(line) != 51 {
			t.Fatalf("fixed-width line of %d bytes: %q", len(line), line)
		}
	}
	if !strings.Contains(string(read("/demo/README.txt")), "safe sample data") {
		t.Fatal("the README does not say the data is made up")
	}

	again, err := seed("/demo")
	if err != nil || len(again) != 5 {
		t.Fatalf("second seed: %v %v", again, err)
	}
	for p, o := range again {
		if o != "already_seeded" {
			t.Fatalf("second seed %s: %s", p, o)
		}
	}
	// A folder that holds something else is never overwritten.
	if _, err = service.PathCommand(ctx, scope, "mkdir-other", store.PathCommand{Operation: "mkdir", Path: "/other"}); err != nil {
		t.Fatal(err)
	}
	mine := []byte("my own notes\n")
	if _, _, err = service.AcceptAt(ctx, scope, "other-readme", int64(len(mine)), secure.Digest(mine), bytes.NewReader(mine), custody.UploadTarget{Path: "/other/README.txt"}); err != nil {
		t.Fatal(err)
	}
	if _, err = seed("/other"); err == nil || !strings.Contains(err.Error(), "already holds other content") {
		t.Fatal("seeded over a file of the account's own", err)
	}
	if !bytes.Equal(read("/other/README.txt"), mine) {
		t.Fatal("the account's own file changed")
	}
	if _, err = service.StatPath(ctx, scope, "/other/invoices/2026-12.csv"); err == nil {
		t.Fatal("seeding went on after a refusal")
	}
	if _, err = seed("/other/README.txt"); err == nil || !strings.Contains(err.Error(), "not a folder") {
		t.Fatal("seeded under a file", err)
	}
	t.Logf("five fictional samples (CSV, JSON, XML, fixed-width, README) seeded into /demo and parsed; a second run changed nothing; a folder of the account's own was refused untouched")
}

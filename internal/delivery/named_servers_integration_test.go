//go:build integration

package delivery

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/store"
)

// Go and PostgreSQL judge the definition of a delivery one after the other. Both
// have to take every way to write a server's address, and refuse the same ones:
// Go took names, PostgreSQL still refused them for nine kinds of servers, and so
// nobody could send to Amazon, Microsoft or Google.
func TestPostgreSQLTakesTheServersThatGoTakes(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	db, err := store.Open(ctx, os.Getenv("FREIGHTCTL_TEST_RUNTIME_FILE"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Pool.Close()
	var addresses struct{ Valid, Refused []string }
	raw, err := os.ReadFile("../../web/tests/fixtures/server-addresses.json")
	if err != nil || json.Unmarshal(raw, &addresses) != nil || len(addresses.Valid) == 0 || len(addresses.Refused) == 0 {
		t.Fatal("the shared list of addresses", err)
	}
	functions := map[string]string{"dav": "dav", "jetstream": "jetstream", "as1": "as1", "as3": "as3", "s3": "s3", "azure": "azure_blob", "gcs": "gcs", "smb": "smb", "as4": "as4", "oftp2": "oftp2", "pesit": "pesit", "graph": "graph_drive"}
	for _, address := range slices.Concat(addresses.Valid, addresses.Refused) {
		want := slices.Contains(addresses.Valid, address)
		for kind, d := range complete(t, address) {
			if kind == "sftp" || kind == "ftps" || kind == "as2" {
				continue // PostgreSQL leaves the address of these to Go
			}
			if got := validProtocolDefinition(d); got != want {
				t.Errorf("%s to %q: Go says %t", kind, address, got)
			}
			raw, err := json.Marshal(d)
			if err != nil {
				t.Fatal(err)
			}
			var got bool
			if err = db.Pool.QueryRow(ctx, "SELECT freightctl_"+functions[kind]+"_delivery_definition($1::jsonb)", raw).Scan(&got); err != nil {
				t.Fatal(kind, err)
			}
			if got != want {
				t.Errorf("%s to %q: PostgreSQL says %t", kind, address, got)
			}
		}
	}
	// No function has a rule of its own for addresses any more.
	var others []string
	if err = db.Pool.QueryRow(ctx, `SELECT coalesce(array_agg(p.proname::text ORDER BY p.proname),'{}') FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
 WHERE n.nspname='public' AND p.proname<>'freightctl_peer_address' AND position(']):[0-9]{1,5}$' IN p.prosrc)>0`).Scan(&others); err != nil || len(others) != 0 {
		t.Error("these judge an address by their own rule:", others, err)
	}
}

// Through the whole way of a delivery: it is created for a server with a name,
// approved, and tried. Nobody has the name here, and that is what the attempt
// says, not that PostgreSQL refused it.
func TestEveryKindOfDeliveryMayNameItsServer(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	db, err := store.Open(ctx, os.Getenv("FREIGHTCTL_TEST_RUNTIME_FILE"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Pool.Close()
	private := t.TempDir()
	token := filepath.Join(private, "token")
	if err = secure.WriteToken(token); err != nil {
		t.Fatal(err)
	}
	scope := store.Scope{Tenant: secure.NewID(), Partner: secure.NewID()}
	if err = store.Provision(ctx, os.Getenv("FREIGHTCTL_TEST_ADMIN_FILE"), scope.Tenant, scope.Partner, token); err != nil {
		t.Fatal(err)
	}
	secret, err := secure.ReadSecret(token, 64)
	if err != nil {
		t.Fatal(err)
	}
	scope.TokenHash = secure.Digest(secret.Bytes)
	secret.Close()
	disk, err := custody.Open(filepath.Join(private, "custody"))
	if err != nil {
		t.Fatal(err)
	}
	defer disk.Close()
	s := &Service{Custody: &custody.Service{DB: db, Disk: disk, MaxFile: 1 << 20, MaxStored: 1 << 24}}
	data := []byte("account;amount\n0001;10\n")
	file, _, err := s.Custody.Accept(ctx, scope, "named", int64(len(data)), secure.Digest(data), bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	const nobody = "nobody.invalid:443"
	kinds := complete(t, nobody)
	as4, oftp2, pesit := as4Request(), oftp2Request(), pesitRequest()
	as4.Destination.Address, oftp2.Destination.Address, pesit.Destination.Address = nobody, nobody, nobody
	as1, as3 := *kinds["as1"].AS1, *kinds["as3"].AS3
	as1.SignedEntitySHA256, as3.SignedEntitySHA256 = "", ""
	for kind, r := range map[string]Request{
		"ftps": {FTPS: kinds["ftps"].FTPS, Directory: kinds["ftps"].Directory}, "dav": {DAV: kinds["dav"].DAV, Directory: kinds["dav"].Directory},
		"jetstream": {JetStream: kinds["jetstream"].JetStream}, "as1": {AS1: &as1}, "as3": {AS3: &as3}, "s3": {S3: kinds["s3"].S3}, "azure": {AzureBlob: kinds["azure"].AzureBlob},
		"gcs": {GCS: kinds["gcs"].GCS}, "smb": {SMB: kinds["smb"].SMB}, "as4": {AS4: as4}, "oftp2": {OFTP2: oftp2}, "pesit": {PeSIT: pesit}, "graph": {GraphDrive: kinds["graph"].GraphDrive},
	} {
		r.FileID, r.Filename = file.ID, "invoices.csv"
		created, err := s.Create(ctx, scope, "create-"+kind, r)
		if err != nil {
			t.Errorf("%s: a server with a name is refused: %v", kind, err)
			continue
		}
		d := created.Delivery
		if _, err = s.Command(ctx, scope, d.ID, "approve-"+kind, "approve", d.DefinitionHash, d.Revision); err != nil {
			t.Errorf("%s: approve: %v", kind, err)
			continue
		}
		if tried, err := s.Work(ctx, scope, d.ID); err != nil || tried.State != "retry" || Code(tried) != "receiver_name_unknown" {
			t.Errorf("%s: an attempt says %+v %v", kind, tried, err)
		}
	}
}

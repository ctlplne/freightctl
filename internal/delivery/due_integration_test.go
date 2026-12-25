//go:build integration

package delivery

import (
	"context"
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/store"
)

// PostgreSQL lets the partners' servers take turns, so it has to read each
// kind of delivery as the code does. A new kind that forgot this would share
// one turn with every other.
func TestPostgreSQLKnowsTheServerOfEveryKindOfDelivery(t *testing.T) {
	ref := os.Getenv("FREIGHTCTL_TEST_RUNTIME_FILE")
	if ref == "" {
		t.Fatal("a real PostgreSQL reference is required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	db, err := store.Open(ctx, ref)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Pool.Close()
	server := func(d *Definition) (name string) {
		t.Helper()
		raw, err := json.Marshal(d)
		if err != nil {
			t.Fatal(err)
		}
		if err = db.Pool.QueryRow(ctx, `SELECT freightctl_delivery_server($1::jsonb)`, raw).Scan(&name); err != nil {
			t.Fatal(err)
		}
		return name
	}
	sftp := &Definition{}
	sftp.Destination.Address = "sftp.partner.example:22"
	if got := server(sftp); got != sftp.Destination.Address {
		t.Error("SFTP goes to", got)
	}
	if got := server(&Definition{AS4: &AS4Definition{}}); got != "" {
		t.Error("a message that the partner fetches goes to", got)
	}
	kinds := 0
	for i := range reflect.TypeFor[Definition]().NumField() {
		field := reflect.TypeFor[Definition]().Field(i)
		if field.Type.Kind() != reflect.Pointer || !strings.HasSuffix(field.Type.Elem().Name(), "Definition") {
			continue
		}
		kinds++
		d, kind := &Definition{}, reflect.New(field.Type.Elem())
		reflect.ValueOf(d).Elem().Field(i).Set(kind)
		place := kind.Elem().FieldByName("Destination")
		if field.Name == "AS2" {
			place = kind.Elem().FieldByName("Target")
		}
		want := strings.ToLower(field.Name) + ".partner.example:443"
		place.FieldByName("Address").SetString(want)
		if field.Name == "GraphDrive" {
			d.GraphDrive.Destination.TokenAddress, d.GraphDrive.Destination.Address, d.GraphDrive.Destination.ContentAddress = "login.example:443", "graph.example:443", want
		}
		if addresses := d.peerAddresses(); addresses[len(addresses)-1] != want {
			t.Errorf("%s: the code connects to %v", field.Name, addresses)
		}
		if got := server(d); got != want {
			t.Errorf("%s: PostgreSQL reads %q", field.Name, got)
		}
	}
	if kinds != 14 {
		t.Error("this test knows 14 kinds beside SFTP, the code", kinds)
	}
}

//go:build networkpeer

package ftpsclient

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/egress"
)

// TestStockFTPSServerByNameWithinTheRules runs inside the network that
// cmd/freightctl's TestDeliveriesReachServersByNameWithinTheOperatorsRules
// builds, where ftps.partner.example is a stock SFTPGo. The control connection
// finds it by name; each data connection goes to a passive port of the same
// machine, which the rules must allow as well, like a firewall.
func TestStockFTPSServerByNameWithinTheRules(t *testing.T) {
	dir, subnet := os.Getenv("FREIGHTCTL_TEST_FTPS"), os.Getenv("FREIGHTCTL_TEST_SUBNET")
	if dir == "" || subnet == "" {
		t.Fatal("this test runs in the network that cmd/freightctl's network journey builds")
	}
	pin := func(name string) string {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return secure.Digest(data)
	}
	d := secure.FTPSDestination{Address: "ftps.partner.example:2121", ServerName: "ftps.partner.example", Mode: "explicit", User: "freightctl",
		CAFile: filepath.Join(dir, "ca.pem"), CASHA256: pin("ca.pem"), PasswordFile: filepath.Join(dir, "password"), PasswordSHA256: pin("password")}
	under := func(ports ...string) context.Context {
		t.Helper()
		rules, err := egress.New([]egress.Rule{{Network: subnet, Ports: ports}})
		if err != nil {
			t.Fatal(err)
		}
		return egress.For(t.Context(), rules, "11111111-1111-4111-8111-111111111111")
	}
	fine := func() error { return nil }
	if _, err := New(egress.For(t.Context(), egress.Standard(), "11111111-1111-4111-8111-111111111111"), d, fine); !errors.Is(err, egress.ErrNotAllowed) {
		t.Fatal("a private address by the standard rules:", err)
	}
	content := []byte("account;amount\n0001;10.00\n")
	c, err := New(under("2121", "50000-50020"), d, fine)
	if err != nil {
		t.Fatal("explicit FTPS by name:", err)
	}
	defer c.Close()
	if _, err = c.StoreStage("/ledger.csv", bytes.NewReader(content), int64(len(content)), 0, secure.Digest(content)); err != nil {
		t.Fatal("a file over a passive port:", err)
	}
	if back, err := c.ReadBounded("/ledger.csv", 1024); err != nil || !bytes.Equal(back, content) {
		t.Fatal("reading it back:", err, len(back))
	}
	narrow, err := New(under("2121"), d, fine)
	if err != nil {
		t.Fatal(err)
	}
	defer narrow.Close()
	if _, err = narrow.StoreStage("/second.csv", bytes.NewReader(content), int64(len(content)), 0, secure.Digest(content)); err == nil {
		t.Fatal("a data port the rules do not name was used")
	}
}

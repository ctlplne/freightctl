//go:build integration

package pesitrecv_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/admission/admissiontest"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/pesit"
	"github.com/ctlplne/freightctl/internal/pesitrecv"
	"github.com/ctlplne/freightctl/internal/protectedfs"
	"github.com/ctlplne/freightctl/internal/store"
)

func protectedFile(t *testing.T, path string, data []byte) {
	t.Helper()
	f, err := protectedfs.CreateExclusive(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.Write(data); err != nil {
		t.Fatal(err)
	}
	if err = f.Close(); err != nil {
		t.Fatal(err)
	}
}

type fixture struct {
	dir                string
	db                 *store.Store
	service            *custody.Service
	scope, writerScope store.Scope
}

func newFixture(t *testing.T, ctx context.Context, maxFile int64) *fixture {
	t.Helper()
	adminRef, runtimeRef := os.Getenv("FREIGHTCTL_TEST_ADMIN_FILE"), os.Getenv("FREIGHTCTL_TEST_RUNTIME_FILE")
	if adminRef == "" || runtimeRef == "" {
		t.Fatal("task-owned PostgreSQL is required")
	}
	dir := filepath.Join(t.TempDir(), "freightctl-pesit-receive")
	if f, err := protectedfs.CreateDirectoryExclusive(dir); err != nil {
		t.Fatal(err)
	} else if err = f.Close(); err != nil {
		t.Fatal(err)
	}
	token := func(name string) (string, string) {
		value := strings.ReplaceAll(secure.NewID()+secure.NewID(), "-", "")
		path := filepath.Join(dir, name+".token")
		protectedFile(t, path, []byte(value))
		return path, secure.Digest([]byte(value))
	}
	adminToken, adminHash := token("admin")
	_, writerHash := token("writer")
	fx := &fixture{dir: dir}
	fx.scope = store.Scope{Tenant: secure.NewID(), Partner: secure.NewID(), TokenHash: adminHash}
	fx.writerScope = store.Scope{Tenant: fx.scope.Tenant, Partner: fx.scope.Partner, TokenHash: writerHash}
	if err := store.Provision(ctx, adminRef, fx.scope.Tenant, fx.scope.Partner, adminToken); err != nil {
		t.Fatal(err)
	}
	var err error
	if fx.db, err = store.Open(ctx, runtimeRef); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(fx.db.Pool.Close)
	if _, err = fx.db.ChangeAccount(ctx, fx.scope, "pesit-inbound-writer", store.AccountCommand{Operation: "create", ID: secure.NewID(), CredentialHash: writerHash,
		Policy: &store.AccountPolicy{Label: "PeSIT inbound actor", Root: "/", Permissions: []string{"read", "write"}}}); err != nil {
		t.Fatal(err)
	}
	disk, err := custody.Open(filepath.Join(dir, "storage"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { disk.Close() })
	fx.service = &custody.Service{DB: fx.db, Disk: disk, MaxFile: maxFile, MaxStored: 16 * maxFile, NamespaceMaxEntries: 100}
	for _, p := range []string{"/inbound", "/inbound/waarp"} {
		if _, err = fx.service.PathCommand(ctx, fx.writerScope, "mkdir"+strings.ReplaceAll(p, "/", "-"), store.PathCommand{Operation: "mkdir", Path: p}); err != nil {
			t.Fatal(err)
		}
	}
	return fx
}

// Callers who connect and say nothing cost only their own address's share,
// and only for as long as signing in may take. Meanwhile a partner calling
// from elsewhere delivers its files.
func TestSilentPeSITCallersTakeOnlyTheirShare(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	fx := newFixture(t, ctx, 1<<20)
	srv, err := pesitrecv.New(ctx, fx.service, fx.writerScope, pesitrecv.Config{Schema: 1, ServerID: "FREIGHT", MaxConcurrent: 16,
		Partners: []pesitrecv.Partner{{RequesterID: "PARTNER", Password: secure.Digest([]byte("SECRET01")), Directory: "/inbound/waarp"}}})
	if err != nil {
		t.Fatal(err)
	}
	srv.SignIn = 2 * time.Second
	listener := admissiontest.Listen(t)
	served := make(chan error, 1)
	go func() { served <- srv.Serve(ctx, listener) }()

	// gone says whether the server hung up within that time.
	gone := func(c net.Conn, within time.Duration) bool {
		_ = c.SetReadDeadline(time.Now().Add(within))
		_, err := io.ReadAll(c)
		var timeout net.Error
		return !(errors.As(err, &timeout) && timeout.Timeout())
	}
	const share = 16 / 4
	var silent []net.Conn
	for range share {
		silent = append(silent, admissiontest.Dial(t, listener.First))
	}
	if gone(silent[share-1], 300*time.Millisecond) {
		t.Fatal("an address was refused its share of calls")
	}
	if !gone(admissiontest.Dial(t, listener.First), time.Second) {
		t.Fatal("one address holds more than its share of calls")
	}
	for i := range 3 {
		content := bytes.Repeat([]byte("record "+strconv.Itoa(i)+";"), 200)
		c := admissiontest.Dial(t, listener.Second)
		result, err := pesit.Send(ctx, c, pesit.InitiatorConfig{RequesterID: "PARTNER", ServerID: "FREIGHT", Password: []byte("SECRET01"), SyncIntervalKB: 64, SyncWindow: 2, Timeout: 20 * time.Second},
			pesit.OutboundFile{FileName: "INVOICE" + strconv.Itoa(i), TransferID: uint32(i + 1), Created: "261222120000", ArticleLength: 512, Size: int64(len(content)),
				Open: func(offset int64) io.Reader { return bytes.NewReader(content[offset:]) }})
		if err != nil || result.Stage != pesit.StageConfirm {
			t.Fatalf("a partner calling from elsewhere: %+v %v", result, err)
		}
	}
	for _, c := range silent {
		if !gone(c, 10*time.Second) {
			t.Fatal("a caller who said nothing was kept")
		}
	}
	if again := admissiontest.Dial(t, listener.First); gone(again, 300*time.Millisecond) {
		t.Fatal("the first address is still refused after its silent callers have gone")
	}
	cancel()
	if err := <-served; err != nil {
		t.Fatal(err)
	}
}

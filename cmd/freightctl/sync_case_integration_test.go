//go:build integration

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/api"
	"github.com/ctlplne/freightctl/internal/audit"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/store"
)

// TestSyncSkipsNamesThatDifferOnlyInCase: the server keeps names exactly,
// so one folder may hold Report.csv and report.csv, while a Windows or
// macOS disk sees them as one file. Like two pupils with the same name in
// a class register read aloud: sync will not guess which is meant. Every
// name in such a group is skipped with names_differ_only_in_case, on each
// run, and no file on either side is replaced or uploaded twice; once the
// clash is gone, the remaining name syncs as usual. A local file whose name
// clashes with a different remote name is skipped too, rather than
// uploaded as a second spelling.
func TestSyncSkipsNamesThatDifferOnlyInCase(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	adminRef, runtimeRef := os.Getenv("FREIGHTCTL_TEST_ADMIN_FILE"), os.Getenv("FREIGHTCTL_TEST_RUNTIME_FILE")
	if adminRef == "" || runtimeRef == "" {
		t.Fatal("real PostgreSQL references required")
	}
	dir := t.TempDir()
	scope := store.Scope{Tenant: secure.NewID(), Partner: secure.NewID()}
	token := filepath.Join(dir, "sync.token")
	if err := secure.WriteToken(token); err != nil {
		t.Fatal(err)
	}
	if err := store.Provision(ctx, adminRef, scope.Tenant, scope.Partner, token); err != nil {
		t.Fatal(err)
	}
	secret, err := secure.ReadSecret(token, 64)
	if err != nil {
		t.Fatal(err)
	}
	scope.TokenHash = secure.Digest(secret.Bytes)
	secret.Close()
	disk, err := custody.Open(filepath.Join(dir, "custody"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { disk.Close() })
	db, err := store.Open(ctx, runtimeRef)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Pool.Close)
	service := &custody.Service{DB: db, Disk: disk, MaxFile: 1 << 20, MaxStored: 64 << 20, NamespaceMaxEntries: 1000}
	server := httptest.NewTLSServer(api.New(service, &audit.Service{DB: db}))
	t.Cleanup(server.Close)
	ca := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	mode := uint32(0o750)
	if _, err = service.PathCommand(ctx, scope, "case-team", store.PathCommand{Operation: "mkdir", Path: "/team", Mode: &mode}); err != nil {
		t.Fatal(err)
	}
	put := func(p, data string) {
		t.Helper()
		if _, _, err := service.AcceptAt(ctx, scope, "seed-"+secure.NewID(), int64(len(data)), secure.Digest([]byte(data)), strings.NewReader(data), custody.UploadTarget{Path: p}); err != nil {
			t.Fatal(p, err)
		}
	}
	remote := func(p string) (string, bool) {
		t.Helper()
		_, stream, err := service.DownloadPath(ctx, scope, p)
		if errors.Is(err, store.ErrNotFound) {
			return "", false
		}
		if err != nil {
			t.Fatal(p, err)
		}
		defer stream.Close()
		b, _ := io.ReadAll(stream)
		return string(b), true
	}
	local := filepath.Join(dir, "binder")
	if err := os.Mkdir(local, 0o700); err != nil {
		t.Fatal(err)
	}
	sync := func() *syncReport {
		t.Helper()
		var out bytes.Buffer
		runSync([]string{"--url", server.URL, "--tenant", scope.Tenant, "--partner", scope.Partner, "--token-file", token, "--ca-file", ca, "--local", local, "--remote", "/team", "--timeout", "1m"}, &out)
		var r syncReport
		if err := json.Unmarshal(out.Bytes(), &r); err != nil {
			t.Fatalf("report: %v %s", err, out.String())
		}
		return &r
	}
	clashes := func(r *syncReport) string {
		var p []string
		for _, s := range r.Skipped {
			if s.Reason == "names_differ_only_in_case" {
				p = append(p, s.Path)
			}
		}
		sort.Strings(p)
		return strings.Join(p, ",")
	}
	entries := func() []string {
		t.Helper()
		list, err := os.ReadDir(local)
		if err != nil {
			t.Fatal(err)
		}
		var names []string
		for _, e := range list {
			if !strings.HasPrefix(e.Name(), ".freightctl") {
				names = append(names, e.Name())
			}
		}
		sort.Strings(names)
		return names
	}

	put("/team/Report.csv", "upper\n")
	put("/team/report.csv", "lower\n")
	put("/team/plain.txt", "plain\n")
	for run := 1; run <= 2; run++ {
		r := sync()
		if got := clashes(r); got != "/Report.csv,/report.csv" || len(r.Downloaded) != map[int]int{1: 1, 2: 0}[run] {
			t.Fatalf("run %d: clashes %q, downloaded %d, report %+v", run, got, len(r.Downloaded), r)
		}
		if got := strings.Join(entries(), ","); got != "plain.txt" {
			t.Fatalf("run %d: the local folder holds %s", run, got)
		}
	}
	if a, _ := remote("/team/Report.csv"); a != "upper\n" {
		t.Fatal("the remote file changed", a)
	}
	if b, _ := remote("/team/report.csv"); b != "lower\n" {
		t.Fatal("the remote file changed", b)
	}

	// Once one spelling is gone, the other syncs as usual.
	entry, err := service.StatPath(ctx, scope, "/team/report.csv")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = service.PathCommand(ctx, scope, "case-remove", store.PathCommand{Operation: "remove", Path: "/team/report.csv", ExpectedRevision: &entry.Revision}); err != nil {
		t.Fatal(err)
	}
	if r := sync(); clashes(r) != "" || len(r.Downloaded) != 1 || r.Downloaded[0].Path != "/Report.csv" {
		t.Fatalf("after the clash: %+v", r)
	}
	if b, err := os.ReadFile(filepath.Join(local, "Report.csv")); err != nil || string(b) != "upper\n" {
		t.Fatal("Report.csv did not arrive", err)
	}

	// A local name that clashes with a different remote one is not uploaded
	// as a second spelling.
	if err = os.WriteFile(filepath.Join(local, "Notes.txt"), []byte("mine\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	put("/team/NOTES.txt", "theirs\n")
	if r := sync(); clashes(r) != "/NOTES.txt,/Notes.txt" || len(r.Uploaded) != 0 {
		t.Fatalf("a local clash: %+v", r)
	}
	if _, ok := remote("/team/Notes.txt"); ok {
		t.Fatal("the local spelling was uploaded beside the remote one")
	}
	if b, _ := os.ReadFile(filepath.Join(local, "Notes.txt")); string(b) != "mine\n" {
		t.Fatal("the local file was replaced", string(b))
	}
}

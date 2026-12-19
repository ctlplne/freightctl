//go:build integration

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/store"
)

// TestEstateFilesMoveAWholeFolderWithOrdinaryTools: 69 files in nested
// folders are exported as two plain USTAR bundles (64 and 5 revisions) and
// an inventory sheet, listed by stock tar, and restored into a fresh
// workspace at the same paths, byte for byte. A second restore replays every
// file. A copy with one byte changed in the second bundle is refused for that
// bundle's five files only, and none of them lands.
func TestEstateFilesMoveAWholeFolderWithOrdinaryTools(t *testing.T) {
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
	tenant := func(name string) (store.Scope, string) {
		t.Helper()
		scope := store.Scope{Tenant: secure.NewID(), Partner: secure.NewID()}
		token := filepath.Join(t.TempDir(), name+".token")
		if err := secure.WriteToken(token); err != nil {
			t.Fatal(err)
		}
		if err := store.Provision(ctx, adminRef, scope.Tenant, scope.Partner, token); err != nil {
			t.Fatal(err)
		}
		s, err := secure.ReadSecret(token, 64)
		if err != nil {
			t.Fatal(err)
		}
		scope.TokenHash = secure.Digest(s.Bytes)
		s.Close()
		return scope, token
	}
	source, sourceToken := tenant("source")
	destination, destinationToken := tenant("destination")
	db, err := store.Open(ctx, runtimeRef)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Pool.Close()
	service := &custody.Service{DB: db, Disk: disk, MaxFile: 1 << 20, MaxStored: 64 << 20}
	for _, dir := range []string{"/reports", "/reports/2026", "/archive"} {
		if _, err = service.PathCommand(ctx, source, "mkdir"+strings.ReplaceAll(dir, "/", "-"), store.PathCommand{Operation: "mkdir", Path: dir}); err != nil {
			t.Fatal(dir, err)
		}
	}
	content := map[string][]byte{"/top.txt": []byte("top\n"), "/reports/summary.txt": []byte("summary\n"), "/archive/a.bin": bytes.Repeat([]byte{0, 1, 2, 3, 255}, 60<<10)}
	for i := 1; i <= 66; i++ {
		content[fmt.Sprintf("/reports/2026/r-%03d.csv", i)] = []byte(fmt.Sprintf("account,amount\nA-%03d,%d\n", i, i*7))
	}
	for p, data := range content {
		if _, _, err = service.AcceptAt(ctx, source, "put"+secure.Digest([]byte(p))[:24], int64(len(data)), secure.Digest(data), bytes.NewReader(data), custody.UploadTarget{Path: p}); err != nil {
			t.Fatal(p, err)
		}
	}
	selectors := func(scope store.Scope, token string) []string {
		return []string{"-tenant", scope.Tenant, "-partner", scope.Partner, "-token-file", token, "-dsn-file", runtimeRef, "-storage", storage}
	}

	out := filepath.Join(privateCLIDirectory(t), "estate-files")
	if err = os.Mkdir(out, 0o700); err != nil {
		t.Fatal(err)
	}
	var buf, progress bytes.Buffer
	if err = runEstateFilesExport(append(selectors(source, sourceToken), "-output-dir", out, "-progress"), &buf, &progress); err != nil {
		t.Fatalf("export: %v %s", err, buf.Bytes())
	}
	// One progress line per bundle, the last with every file packed.
	if lines := strings.Split(strings.TrimSpace(progress.String()), "\n"); len(lines) != 2 || !strings.HasPrefix(lines[0], "estate-files-export: 64 of 69 files packed in 1 bundles, ") ||
		!strings.HasPrefix(lines[1], "estate-files-export: 69 of 69 files packed in 2 bundles, ") {
		t.Fatalf("export progress %q", progress.String())
	}
	var receipt struct {
		Files   int `json:"files"`
		Bundles int `json:"bundles"`
	}
	if json.Unmarshal(buf.Bytes(), &receipt) != nil || receipt.Files != 69 || receipt.Bundles != 2 {
		t.Fatalf("export receipt %s", buf.Bytes())
	}
	listing, err := exec.Command("tar", "-tf", filepath.Join(out, "files-0002.tar")).Output()
	if err != nil || strings.Count(string(listing), "files/") != 5 || !strings.HasPrefix(string(listing), "manifest.json\n") {
		t.Fatalf("stock tar listing of the second bundle: %v %q", err, listing)
	}

	restore := func(dir, root string) (map[string]int, error) {
		t.Helper()
		var buf, progress bytes.Buffer
		err := runEstateFilesRestore(append(selectors(destination, destinationToken), "-input-dir", dir, "-destination-root", root, "-progress"), &buf, &progress)
		// The last progress line counts every file of the inventory.
		lines := strings.Split(strings.TrimSpace(progress.String()), "\n")
		var done, total, refusedFiles int
		if n, perr := fmt.Sscanf(lines[len(lines)-1], "estate-files-restore: %d of %d files done, %d refused", &done, &total, &refusedFiles); perr != nil || n != 3 || total == 0 || done != total {
			t.Fatalf("restore progress %q", progress.String())
		}
		var report struct {
			Counts map[string]int       `json:"counts"`
			Files  []estateFilesOutcome `json:"files"`
		}
		if json.Unmarshal(buf.Bytes(), &report) != nil {
			t.Fatalf("restore report %v %s", err, buf.Bytes())
		}
		for _, f := range report.Files {
			if strings.HasPrefix(f.Outcome, "refused") {
				t.Logf("first refusal: %s %s", f.Path, f.Outcome)
				break
			}
		}
		return report.Counts, err
	}
	counts, err := restore(out, "/")
	if err != nil || counts["restored"] != 69 {
		t.Fatalf("restore: %v %v", counts, err)
	}
	read := func(scope store.Scope, p string) []byte {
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
	for p, data := range content {
		if !bytes.Equal(read(destination, p), data) {
			t.Fatalf("%s restored with different bytes", p)
		}
	}
	if counts, err = restore(out, "/"); err != nil || counts["replayed"] != 69 {
		t.Fatalf("second restore: %v %v", counts, err)
	}

	// One changed byte in the second bundle: its five files are refused and
	// none of them lands; the first bundle's files still restore.
	tampered := filepath.Join(privateCLIDirectory(t), "tampered")
	if err = os.Mkdir(tampered, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"files-0001.tar", "files-0002.tar", "estate-files.json"} {
		data, err := os.ReadFile(filepath.Join(out, name))
		if err != nil {
			t.Fatal(err)
		}
		if name == "files-0002.tar" {
			data[len(data)-2048] ^= 1
		}
		if err = os.WriteFile(filepath.Join(tampered, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err = service.PathCommand(ctx, destination, "mkdir-tamper", store.PathCommand{Operation: "mkdir", Path: "/tamper"}); err != nil {
		t.Fatal(err)
	}
	counts, err = restore(tampered, "/tamper")
	if err == nil || counts["refused"] != 5 || counts["restored"] != 64 {
		t.Fatalf("tampered restore: %v %v", counts, err)
	}
	var sheet estateFilesSheet
	raw, _ := os.ReadFile(filepath.Join(out, "estate-files.json"))
	if json.Unmarshal(raw, &sheet) != nil {
		t.Fatal("inventory sheet")
	}
	for _, f := range sheet.Files {
		if f.Bundle != "files-0002.tar" {
			continue
		}
		if _, err = service.StatPath(ctx, destination, "/tamper"+f.Path); err == nil {
			t.Fatalf("%s landed from a tampered bundle", f.Path)
		}
	}
	t.Logf("69 files in nested folders exported as 2 stock-tar bundles and an inventory sheet, restored byte for byte, replayed on a second run; a one-byte change refused exactly the 5 files of its bundle")
}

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
	"slices"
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

// TestEstateFilesCarryEachFilesHistory: with --history the export packs
// every earlier revision of each file whose bytes still exist, oldest first,
// and the inventory (freightctl-estate-files-v2) records each one's size,
// SHA-256, publisher and time, plus the file's owner and mode; a revision
// retention deleted stays listed with its digest and no bundle. The restore
// replays each file's history in order, every later revision replacing
// exactly the one the step before put there, so the destination's revision
// list holds the same bytes in the same order with the newest current. A
// rerun replays every step, and a destination path that already holds
// another file is refused at the first step and left as it was.
func TestEstateFilesCarryEachFilesHistory(t *testing.T) {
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
	source, sourceToken := tenant("history-source")
	destination, destinationToken := tenant("history-destination")
	db, err := store.Open(ctx, runtimeRef)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Pool.Close()
	service := &custody.Service{DB: db, Disk: disk, MaxFile: 1 << 20, MaxStored: 64 << 20}
	publish := func(scope store.Scope, p string, editions ...string) []*store.File {
		t.Helper()
		var out []*store.File
		for i, edition := range editions {
			data := []byte(edition)
			target := custody.UploadTarget{Path: p, RequireAbsent: i == 0}
			if i > 0 {
				entry, err := service.StatPath(ctx, scope, p)
				if err != nil {
					t.Fatal(err)
				}
				target.ExpectedRevision = &entry.Revision
			}
			file, _, err := service.AcceptAt(ctx, scope, "history-"+secure.Digest([]byte(p + edition))[:24], int64(len(data)), secure.Digest(data), bytes.NewReader(data), target)
			if err != nil {
				t.Fatal(p, err)
			}
			out = append(out, file)
		}
		return out
	}
	notes := publish(source, "/notes.txt", "first draft\n", "second draft\n", "final text\n")
	old := publish(source, "/old.txt", "kept only as a digest\n", "what remains\n")
	single := publish(source, "/single.txt", "one edition\n")
	// /single-copy.txt names the very revision /single.txt names.
	if _, err = service.CopyFileIfCurrent(ctx, source, "history-copy", "/single.txt", "/single-copy.txt", single[0].ID, single[0].SHA256); err != nil {
		t.Fatal(err)
	}
	sourceIdentity, err := db.Identity(ctx, source)
	if err != nil {
		t.Fatal(err)
	}
	// Retention deletes the oldest bytes of /old.txt; its record stays.
	if _, err = db.SetRetentionPolicy(ctx, source, "history-policy", store.RetentionPolicyCommand{ExpectedRevision: 0, MinimumSeconds: 0}); err != nil {
		t.Fatal(err)
	}
	if _, err = service.DeleteFile(ctx, source, "history-delete", old[0].ID, "operator"); err != nil {
		t.Fatal(err)
	}
	// Legal holds: two on the current notes, one on an earlier draft, one
	// on the revision both single paths name, and one on /old.txt that is
	// released again and so must not travel.
	for i, h := range []struct{ file, ref string }{{notes[2].ID, "CASE-B"}, {notes[2].ID, "CASE-A"}, {notes[1].ID, "CASE-OLD"}, {single[0].ID, "CASE-SHARED"}, {old[1].ID, "CASE-GONE"}} {
		if _, err = db.PlaceLegalHold(ctx, source, fmt.Sprintf("history-hold-%d", i), h.file, h.ref); err != nil {
			t.Fatal(h.ref, err)
		}
	}
	gone, err := db.FileRetention(ctx, source, old[1].ID)
	if err != nil || len(gone.Holds) != 1 {
		t.Fatal(gone, err)
	}
	if _, err = db.ReleaseLegalHold(ctx, source, "history-release", gone.Holds[0].ID); err != nil {
		t.Fatal(err)
	}
	selectors := func(scope store.Scope, token string) []string {
		return []string{"-tenant", scope.Tenant, "-partner", scope.Partner, "-token-file", token, "-dsn-file", runtimeRef, "-storage", storage}
	}

	out := filepath.Join(privateCLIDirectory(t), "estate-history")
	if err = os.Mkdir(out, 0o700); err != nil {
		t.Fatal(err)
	}
	var buf, progress bytes.Buffer
	if err = runEstateFilesExport(append(selectors(source, sourceToken), "-output-dir", out, "-history", "-progress"), &buf, &progress); err != nil {
		t.Fatalf("export: %v %s", err, buf.Bytes())
	}
	if !strings.Contains(progress.String(), "estate-files-export: 5 of 5 revisions packed in 1 bundles, ") {
		t.Fatalf("export progress %q", progress.String())
	}
	raw, err := os.ReadFile(filepath.Join(out, estateFilesManifest))
	if err != nil {
		t.Fatal(err)
	}
	var sheet estateFilesSheet
	if err = json.Unmarshal(raw, &sheet); err != nil || sheet.SchemaVersion != 4 || sheet.Profile != estateFilesHolds || sheet.LegalHolds != "included" || len(sheet.Files) != 4 {
		t.Fatalf("history sheet: %v %s", err, raw)
	}
	byPath := map[string]estateFile{}
	for _, f := range sheet.Files {
		byPath[f.Path] = f
	}
	n := byPath["/notes.txt"]
	if n.RevisionID != notes[2].ID || len(n.History) != 2 || n.History[0].RevisionID != notes[0].ID || n.History[1].RevisionID != notes[1].ID ||
		n.History[0].SHA256 != notes[0].SHA256 || n.History[0].Bundle == "" || n.History[0].PublishedBy != sourceIdentity.Actor ||
		n.Owner != sourceIdentity.Actor || n.Mode == nil || n.PublishedAt == nil || n.PublishedBy != sourceIdentity.Actor || n.HistoryTruncated {
		t.Fatalf("/notes.txt in the sheet: %+v", n)
	}
	if !slices.Equal(n.LegalHolds, []string{"CASE-A", "CASE-B"}) || len(n.History[0].LegalHolds) != 0 || !slices.Equal(n.History[1].LegalHolds, []string{"CASE-OLD"}) {
		t.Fatalf("/notes.txt legal holds in the sheet: %+v", n)
	}
	if o := byPath["/old.txt"]; len(o.History) != 1 || !o.History[0].BytesDeleted || o.History[0].Bundle != "" || o.History[0].SHA256 != old[0].SHA256 || len(o.LegalHolds) != 0 {
		t.Fatalf("/old.txt in the sheet: %+v", o)
	}
	for _, p := range []string{"/single.txt", "/single-copy.txt"} {
		if s := byPath[p]; len(s.History) != 0 || s.RevisionID != single[0].ID || !slices.Equal(s.LegalHolds, []string{"CASE-SHARED"}) {
			t.Fatalf("%s in the sheet: %+v", p, s)
		}
	}
	listing, err := exec.Command("tar", "-tf", filepath.Join(out, "files-0001.tar")).Output()
	if err != nil || strings.Count(string(listing), "files/") != 5 {
		t.Fatalf("stock tar listing: %v %q", err, listing)
	}

	restore := func(scope store.Scope, token string) (map[string]estateFilesOutcome, error) {
		t.Helper()
		var buf, progress bytes.Buffer
		err := runEstateFilesRestore(append(selectors(scope, token), "-input-dir", out), &buf, &progress)
		var report struct {
			Files []estateFilesOutcome `json:"files"`
		}
		if json.Unmarshal(buf.Bytes(), &report) != nil {
			t.Fatalf("restore report %v %s", err, buf.Bytes())
		}
		got := map[string]estateFilesOutcome{}
		for _, f := range report.Files {
			got[f.Path] = f
		}
		return got, err
	}
	first, err := restore(destination, destinationToken)
	if err != nil {
		t.Fatalf("restore: %v %+v", err, first)
	}
	if o := first["/notes.txt"]; o.Outcome != "restored" || len(o.History) != 2 || o.History[0].Outcome != "restored" || o.History[1].Outcome != "restored" ||
		o.LegalHolds != "placed" || o.History[0].LegalHolds != "" || o.History[1].LegalHolds != "placed" {
		t.Fatalf("/notes.txt restore: %+v", o)
	}
	if o := first["/old.txt"]; o.Outcome != "restored" || len(o.History) != 1 || o.History[0].Outcome != "bytes_deleted_at_source" || o.LegalHolds != "" {
		t.Fatalf("/old.txt restore: %+v", o)
	}
	for _, p := range []string{"/single.txt", "/single-copy.txt"} {
		if o := first[p]; o.Outcome != "restored" || o.LegalHolds != "placed" {
			t.Fatalf("%s restore: %+v", p, o)
		}
	}
	// The destination's own revision list holds the same bytes in order.
	h, err := service.ReadEntryRevisions(ctx, destination, "/notes.txt")
	if err != nil || len(h.Revisions) != 3 || !h.Revisions[0].Current {
		t.Fatalf("destination revisions: %+v %v", h, err)
	}
	for i, r := range h.Revisions {
		if r.SHA256 != notes[2-i].SHA256 {
			t.Fatalf("destination revision %d holds %s, want %s", i, r.SHA256, notes[2-i].SHA256)
		}
	}
	if r := first["/notes.txt"]; r.History[0].RevisionID != h.Revisions[2].RevisionID || r.History[1].RevisionID != h.Revisions[1].RevisionID || r.RevisionID != h.Revisions[0].RevisionID {
		t.Fatalf("the restore report does not name the destination's revisions: %+v %+v", r, h.Revisions)
	}
	// Each restored revision is held under exactly the cases its source
	// revision was; each copy of the shared bytes is held on its own.
	held := func(file string) []string {
		t.Helper()
		v, err := db.FileRetention(ctx, destination, file)
		if err != nil {
			t.Fatal(err)
		}
		var refs []string
		for _, hold := range v.Holds {
			if hold.ReleasedAt == nil {
				refs = append(refs, hold.CaseReference)
			}
		}
		slices.Sort(refs)
		return refs
	}
	notesNow := h.Revisions[0].RevisionID
	if a, b, c := held(notesNow), held(h.Revisions[1].RevisionID), held(h.Revisions[2].RevisionID); !slices.Equal(a, []string{"CASE-A", "CASE-B"}) ||
		!slices.Equal(b, []string{"CASE-OLD"}) || len(c) != 0 {
		t.Fatalf("destination /notes.txt holds: %v %v %v", a, b, c)
	}
	copies := map[string]bool{}
	for _, p := range []string{"/single.txt", "/single-copy.txt", "/old.txt"} {
		entry, err := service.StatPath(ctx, destination, p)
		if err != nil {
			t.Fatal(err)
		}
		want := []string{"CASE-SHARED"}
		if p == "/old.txt" {
			want = nil
		} else {
			copies[entry.FileID] = true
		}
		if got := held(entry.FileID); !slices.Equal(got, want) {
			t.Fatalf("destination %s holds: %v", p, got)
		}
	}
	if len(copies) != 2 {
		t.Fatalf("the two single paths are one destination file: %v", copies)
	}
	if h, err = service.ReadEntryRevisions(ctx, destination, "/old.txt"); err != nil || len(h.Revisions) != 1 || h.Revisions[0].SHA256 != old[1].SHA256 {
		t.Fatalf("destination /old.txt revisions: %+v %v", h, err)
	}
	again, err := restore(destination, destinationToken)
	if err != nil || again["/notes.txt"].Outcome != "replayed" || again["/notes.txt"].History[0].Outcome != "replayed" || again["/notes.txt"].History[1].Outcome != "replayed" ||
		again["/notes.txt"].LegalHolds != "placed" || again["/single-copy.txt"].LegalHolds != "placed" {
		t.Fatalf("second restore: %v %+v", err, again["/notes.txt"])
	}
	if v, err := db.FileRetention(ctx, destination, notesNow); err != nil || len(v.Holds) != 2 {
		t.Fatalf("a rerun changed the current notes' holds: %+v %v", v, err)
	}
	if h, err = service.ReadEntryRevisions(ctx, destination, "/notes.txt"); err != nil || len(h.Revisions) != 3 {
		t.Fatalf("a rerun changed the history: %+v %v", h, err)
	}

	// A destination that already holds another /notes.txt keeps it.
	occupied, occupiedToken := tenant("history-occupied")
	mine := publish(occupied, "/notes.txt", "someone else's notes\n")
	got, err := restore(occupied, occupiedToken)
	if err == nil || !strings.HasPrefix(got["/notes.txt"].Outcome, "refused") || got["/notes.txt"].History[0].Outcome == "restored" {
		t.Fatalf("an occupied path: %v %+v", err, got["/notes.txt"])
	}
	if h, err = service.ReadEntryRevisions(ctx, occupied, "/notes.txt"); err != nil || len(h.Revisions) != 1 || h.Revisions[0].RevisionID != mine[0].ID {
		t.Fatalf("the occupied path changed: %+v %v", h, err)
	}

	// An account that may not read legal holds exports the files but says
	// it did not read their holds, and a restore of that export says so too.
	readerToken := filepath.Join(t.TempDir(), "history-reader.token")
	if err = secure.WriteToken(readerToken); err != nil {
		t.Fatal(err)
	}
	secret, err := secure.ReadSecret(readerToken, 64)
	if err != nil {
		t.Fatal(err)
	}
	readerHash := secure.Digest(secret.Bytes)
	secret.Close()
	if _, err = db.ChangeAccount(ctx, source, "history-reader", store.AccountCommand{Operation: "create", ID: secure.NewID(), CredentialHash: readerHash,
		Policy: &store.AccountPolicy{Label: "reader", Root: "/", Permissions: []string{"read", "list"}}}); err != nil {
		t.Fatal(err)
	}
	unread := filepath.Join(privateCLIDirectory(t), "estate-history-unread")
	if err = os.Mkdir(unread, 0o700); err != nil {
		t.Fatal(err)
	}
	buf.Reset()
	if err = runEstateFilesExport(append(selectors(source, readerToken), "-output-dir", unread, "-history"), &buf, io.Discard); err != nil {
		t.Fatalf("a reader's export: %v %s", err, buf.Bytes())
	}
	if raw, err = os.ReadFile(filepath.Join(unread, estateFilesManifest)); err != nil {
		t.Fatal(err)
	}
	var unreadSheet estateFilesSheet
	if err = json.Unmarshal(raw, &unreadSheet); err != nil || unreadSheet.LegalHolds != "not_read" || len(unreadSheet.Files) != 4 {
		t.Fatalf("a reader's sheet: %v %s", err, raw)
	}
	for _, f := range unreadSheet.Files {
		if len(f.LegalHolds) != 0 || len(f.History) > 0 && len(f.History[len(f.History)-1].LegalHolds) != 0 {
			t.Fatalf("a reader's sheet lists holds: %+v", f)
		}
	}
	fresh, freshToken := tenant("history-unread")
	buf.Reset()
	if err = runEstateFilesRestore(append(selectors(fresh, freshToken), "-input-dir", unread), &buf, io.Discard); err != nil {
		t.Fatalf("restore a reader's export: %v %s", err, buf.Bytes())
	}
	var unreadReport struct {
		LegalHolds string `json:"legal_holds"`
	}
	if json.Unmarshal(buf.Bytes(), &unreadReport) != nil || unreadReport.LegalHolds != "not_read_at_source" {
		t.Fatalf("restore of a reader's export: %s", buf.Bytes())
	}
	t.Logf("4 files (two naming one revision), 5 revisions with bytes and 1 deleted one exported as one stock-tar bundle and a v4 sheet; history replayed in order with each revision's legal holds placed again (the shared revision held on both destination copies, a released hold left behind), rerun replayed, an occupied path left as it was, and a reader's export says it did not read holds")
}

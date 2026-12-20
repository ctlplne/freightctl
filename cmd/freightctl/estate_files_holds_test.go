package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ctlplne/freightctl/internal/portability"
)

// A v4 sheet lists legal holds only when it says it read them, each an
// opaque case reference, sorted, once, and never on a revision whose bytes
// retention deleted. The sheet is checked before the restore opens the
// database, so a sheet that breaks those rules is refused as a bundle
// error, and a sheet that keeps them gets past the check, to the next
// step: reading the partner token, which here does not exist.
func TestEstateFilesSheetListsLegalHoldsOnlyAsRead(t *testing.T) {
	const tenant, partner, owner = "11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222", "33333333-3333-4333-8333-333333333333"
	mode := uint32(0o640)
	at := time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC)
	digest := strings.Repeat("a", 64)
	valid := func() estateFilesSheet {
		return estateFilesSheet{SchemaVersion: 4, Profile: estateFilesHolds, SourceTenant: tenant, SourcePartner: partner, Root: "/", LegalHolds: "included",
			Bundles: []estateFileBundle{{Name: "files-0001.tar", SHA256: digest, Files: 2, Bytes: 20}},
			Files: []estateFile{{Path: "/settlement.csv", RevisionID: "44444444-4444-4444-8444-444444444444", Bytes: 10, SHA256: digest, Bundle: "files-0001.tar",
				Owner: owner, Mode: &mode, PublishedAt: &at, PublishedBy: owner, LegalHolds: []string{"CASE-1", "CASE-2"},
				History: []estateRevision{
					{RevisionID: "55555555-5555-4555-8555-555555555555", Bytes: 10, SHA256: digest, PublishedAt: at, PublishedBy: owner, Bundle: "files-0001.tar", LegalHolds: []string{"CASE-1"}},
					{RevisionID: "66666666-6666-4666-8666-666666666666", Bytes: 5, SHA256: digest, PublishedAt: at, PublishedBy: owner, BytesDeleted: true},
				}}}}
	}
	restore := func(sheet estateFilesSheet) error {
		t.Helper()
		dir := t.TempDir()
		data, err := json.Marshal(sheet)
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(filepath.Join(dir, estateFilesManifest), data, 0o600); err != nil {
			t.Fatal(err)
		}
		return runEstateFilesRestore([]string{"--input-dir", dir, "--tenant", tenant, "--partner", partner, "--token-file", filepath.Join(dir, "no-such.token"),
			"--dsn-file", filepath.Join(dir, "no-such.dsn")}, io.Discard, io.Discard)
	}
	// pastSheet says the run reached the token step after the sheet check.
	pastSheet := func(err error) bool {
		return err != nil && !errors.Is(err, portability.ErrBundle) && strings.Contains(err.Error(), "secret reference")
	}
	if err := restore(valid()); !pastSheet(err) {
		t.Fatal("a sheet that keeps the rules did not get past the sheet check", err)
	}
	for name, change := range map[string]func(*estateFilesSheet){
		"holds listed though not read": func(s *estateFilesSheet) { s.LegalHolds = "not_read" },
		"no word on holds":             func(s *estateFilesSheet) { s.LegalHolds = "" },
		"an unknown word on holds":     func(s *estateFilesSheet) { s.LegalHolds = "some" },
		"holds out of order":           func(s *estateFilesSheet) { s.Files[0].LegalHolds = []string{"CASE-2", "CASE-1"} },
		"a hold twice":                 func(s *estateFilesSheet) { s.Files[0].LegalHolds = []string{"CASE-1", "CASE-1"} },
		"a reference with free text":   func(s *estateFilesSheet) { s.Files[0].LegalHolds = []string{"case one"} },
		"a hold on deleted bytes":      func(s *estateFilesSheet) { s.Files[0].History[1].LegalHolds = []string{"CASE-1"} },
		"more holds than the bound": func(s *estateFilesSheet) {
			s.Files[0].LegalHolds = nil
			for i := 0; i <= maxEstateFileHolds; i++ {
				s.Files[0].LegalHolds = append(s.Files[0].LegalHolds, fmt.Sprintf("CASE-%05d", i))
			}
		},
		"holds on a v3 sheet": func(s *estateFilesSheet) {
			s.SchemaVersion, s.Profile = 3, estateFilesGroups
		},
	} {
		sheet := valid()
		change(&sheet)
		if err := restore(sheet); !errors.Is(err, portability.ErrBundle) {
			t.Errorf("%s: %v", name, err)
		}
	}
	notRead := valid()
	notRead.LegalHolds = "not_read"
	notRead.Files[0].LegalHolds, notRead.Files[0].History[0].LegalHolds = nil, nil
	if err := restore(notRead); !pastSheet(err) {
		t.Fatal("a sheet that could not read holds and lists none was refused", err)
	}
}

//go:build integration

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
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
	"github.com/ctlplne/freightctl/internal/portability"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/ctlplne/freightctl/internal/workflow"
)

// TestEstateFilesBringOwnersAndModesBack moves a folder whose files belong
// to three accounts with the ordinary exit commands, in order: estate-export
// and estate-restore bring alice's account over as a new destination
// account (carol and the administrator are left unbound), then
// estate-files-export --history and estate-files-restore --accounts <the
// estate-restore report> put every file back with its recorded mode, and
// alice's file is given to alice's new account, so alice can read her
// private file and nobody else but an administrator can. Carol's file stays
// with the restorer (not_mapped). A rerun changes nothing, and an account
// that is not an administrator cannot give files away: its restore says so
// and exits nonzero.
func TestEstateFilesBringOwnersAndModesBack(t *testing.T) {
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
	source, sourceToken := tenant("owners-source")
	destination, destinationToken := tenant("owners-destination")
	db, err := store.Open(ctx, runtimeRef)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Pool.Close()
	service := &custody.Service{DB: db, Disk: disk, MaxFile: 1 << 20, MaxStored: 64 << 20}
	hashOf := func(token string) string {
		t.Helper()
		s, err := secure.ReadSecret(token, 64)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		return secure.Digest(s.Bytes)
	}
	account := func(scope store.Scope, label string, permissions ...string) (string, store.Scope, string) {
		t.Helper()
		token := filepath.Join(t.TempDir(), label+".token")
		if err := secure.WriteToken(token); err != nil {
			t.Fatal(err)
		}
		id, hash := secure.NewID(), hashOf(token)
		if _, err := db.ChangeAccount(ctx, scope, secure.NewID(), store.AccountCommand{Operation: "create", ID: id, CredentialHash: hash,
			Policy: &store.AccountPolicy{Label: label, Root: "/", Permissions: permissions}}); err != nil {
			t.Fatal(label, err)
		}
		return id, store.Scope{Tenant: scope.Tenant, Partner: scope.Partner, TokenHash: hash}, token
	}
	aliceID, alice, _ := account(source, "alice", "list", "read", "write")
	carolID, carol, _ := account(source, "carol", "list", "read", "write")
	// alice and carol work together as the Team group.
	teamID := secure.NewID()
	if _, err = db.ChangeAccountGroup(ctx, source, store.AccountGroupCommand{Operation: "create", ID: teamID,
		Group: &store.AccountGroupInput{Label: "Team", Members: []string{aliceID, carolID}}}); err != nil {
		t.Fatal(err)
	}
	open := uint32(0o777)
	if _, err = service.PathCommand(ctx, source, "owners-team", store.PathCommand{Operation: "mkdir", Path: "/team", Mode: &open}); err != nil {
		t.Fatal(err)
	}
	publish := func(scope store.Scope, p, text string, mode uint32) {
		t.Helper()
		data := []byte(text)
		if _, _, err := service.AcceptAt(ctx, scope, "owners-"+secure.Digest([]byte(p))[:24], int64(len(data)), secure.Digest(data), bytes.NewReader(data),
			custody.UploadTarget{Path: p, RequireAbsent: true, Mode: &mode}); err != nil {
			t.Fatal(p, err)
		}
	}
	// alice's private folder with a plan inside, and an empty archive folder.
	private, archived := uint32(0o700), uint32(0o755)
	if _, err = service.PathCommand(ctx, alice, "owners-alice-private", store.PathCommand{Operation: "mkdir", Path: "/team/alice-private", Mode: &private}); err != nil {
		t.Fatal(err)
	}
	if _, err = service.PathCommand(ctx, source, "owners-archive", store.PathCommand{Operation: "mkdir", Path: "/team/archive", Mode: &archived}); err != nil {
		t.Fatal(err)
	}
	// Finance is limited to the Team group, and Audit to an Auditors group
	// that will not be brought over. A file made in a group's folder takes
	// its group.
	auditorsID := secure.NewID()
	if _, err = db.ChangeAccountGroup(ctx, source, store.AccountGroupCommand{Operation: "create", ID: auditorsID,
		Group: &store.AccountGroupInput{Label: "Auditors", Members: []string{carolID}}}); err != nil {
		t.Fatal(err)
	}
	shared := uint32(0o770)
	for dir, group := range map[string]string{"/team/finance": teamID, "/team/audit": auditorsID} {
		made, err := service.PathCommand(ctx, source, "owners-mkdir-"+dir[6:], store.PathCommand{Operation: "mkdir", Path: dir, Mode: &shared})
		if err != nil {
			t.Fatal(err)
		}
		g := group
		if _, err = service.PathCommand(ctx, source, "owners-group-"+dir[6:], store.PathCommand{Operation: "setstat", Path: dir, Group: &g, ExpectedRevision: &made.Entry.Revision}); err != nil {
			t.Fatal(err)
		}
	}
	publish(carol, "/team/finance/ledger.csv", "account;amount\n0001;10\n", 0o660)
	publish(alice, "/team/alice-private/plan.txt", "alice's plan\n", 0o600)
	publish(alice, "/team/alice.txt", "alice's figures\n", 0o600)
	publish(carol, "/team/carol.txt", "carol's notes\n", 0o660)
	publish(source, "/team/admin.txt", "the administrator's list\n", 0o644)
	selectors := func(scope store.Scope, token string) []string {
		return []string{"-tenant", scope.Tenant, "-partner", scope.Partner, "-token-file", token, "-dsn-file", runtimeRef, "-storage", storage}
	}
	dir := privateCLIDirectory(t)

	// The accounts move first: estate-export, then estate-restore with
	// bindings for alice only, whose report the operator keeps.
	archive := filepath.Join(dir, "estate.tar")
	var buf bytes.Buffer
	if err = runEstateExport(ctx, runtimeRef, sourceToken, source.Tenant, source.Partner, archive, &buf); err != nil {
		t.Fatal("estate-export", err)
	}
	var exported estateExportReceipt
	if err = json.Unmarshal(buf.Bytes(), &exported); err != nil {
		t.Fatal(err)
	}
	listed, err := exec.Command("tar", "-xOf", archive, "manifest.json").Output()
	if err != nil {
		t.Fatal("stock tar", err)
	}
	var manifest portability.EstateManifest
	if err = json.Unmarshal(listed, &manifest); err != nil {
		t.Fatal(err)
	}
	aliceMember, teamMember := "", ""
	for _, m := range manifest.Members {
		var ref custody.AccountExportReference
		if m.Kind == "account" && json.Unmarshal(m.Source, &ref) == nil && ref.ID == aliceID {
			aliceMember = m.Name
		}
		var group custody.AccountGroupExportReference
		if m.Kind == "account_group" && json.Unmarshal(m.Source, &group) == nil && group.ID == teamID {
			teamMember = m.Name
		}
	}
	if aliceMember == "" || teamMember == "" {
		t.Fatalf("alice's account or the Team group is not in the estate: %s", listed)
	}
	newTeamID := secure.NewID()
	newAliceToken := filepath.Join(dir, "new-alice.token")
	if err = secure.WriteToken(newAliceToken); err != nil {
		t.Fatal(err)
	}
	newAliceID := secure.NewID()
	value := func(v any) json.RawMessage {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	bindings, err := json.Marshal(estateBindings{Schema: 1, Estate: exported.SHA256, References: map[string]workflow.Reference{},
		Members: map[string]map[string]json.RawMessage{aliceMember: {"account_id": value(newAliceID), "policy.namespace_root": value("/"),
			"policy.permissions": value([]string{"list", "read", "write"}), "--new-token-file": value(newAliceToken)},
			teamMember: {"id": value(newTeamID)}}})
	if err != nil {
		t.Fatal(err)
	}
	bindingsFile := filepath.Join(dir, "bindings.json")
	if err = os.WriteFile(bindingsFile, bindings, 0o600); err != nil {
		t.Fatal(err)
	}
	buf.Reset()
	if err = runEstateRestore(append(selectors(destination, destinationToken), "-input", archive, "-bindings-file", bindingsFile), &buf); err != nil {
		t.Fatalf("estate-restore: %v %s", err, buf.Bytes())
	}
	accountsReport := filepath.Join(dir, "estate-restore-report.json")
	if err = os.WriteFile(accountsReport, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	var accounts estateRestoreReport
	if err = json.Unmarshal(buf.Bytes(), &accounts); err != nil {
		t.Fatal(err)
	}
	restoredAlice, restoredTeam := false, false
	for _, m := range accounts.Members {
		restoredAlice = restoredAlice || m.Name == aliceMember && m.Outcome == "restored" && m.AccountID == newAliceID
		// carol was not brought over, so the group leaves her out.
		restoredTeam = restoredTeam || m.Name == teamMember && m.Outcome == "restored" && m.GroupID == newTeamID && slices.Equal(m.MembersLeftOut, []string{carolID})
	}
	if !restoredAlice || !restoredTeam {
		t.Fatalf("estate-restore did not make alice's new account and the Team group: %s", buf.Bytes())
	}
	groups, err := db.AccountGroups(ctx, destination)
	if err != nil || len(groups) != 1 || groups[0].ID != newTeamID || groups[0].Label != "Team" || groups[0].State != "active" || !slices.Equal(groups[0].Members, []string{newAliceID}) {
		t.Fatalf("the destination's groups: %+v %v", groups, err)
	}
	// Running it again replays the account and the group.
	var replay bytes.Buffer
	if err = runEstateRestore(append(selectors(destination, destinationToken), "-input", archive, "-bindings-file", bindingsFile), &replay); err != nil {
		t.Fatalf("estate-restore again: %v %s", err, replay.Bytes())
	}
	var replayed estateRestoreReport
	if err = json.Unmarshal(replay.Bytes(), &replayed); err != nil {
		t.Fatal(err)
	}
	for _, m := range replayed.Members {
		if (m.Name == aliceMember || m.Name == teamMember) && m.Outcome != "replayed" {
			t.Fatalf("a second estate-restore did not replay %s: %+v", m.Name, m)
		}
	}
	newAlice := store.Scope{Tenant: destination.Tenant, Partner: destination.Partner, TokenHash: hashOf(newAliceToken)}

	// Then the files, with their history, owners and modes.
	out := filepath.Join(dir, "files")
	if err = os.Mkdir(out, 0o700); err != nil {
		t.Fatal(err)
	}
	buf.Reset()
	if err = runEstateFilesExport(append(selectors(source, sourceToken), "-output-dir", out, "-history"), &buf, io.Discard); err != nil {
		t.Fatalf("estate-files-export: %v %s", err, buf.Bytes())
	}
	var folders map[string]estateFolderOutcome
	restore := func(scope store.Scope, token string, extra ...string) (map[string]estateFilesOutcome, error) {
		t.Helper()
		var buf bytes.Buffer
		err := runEstateFilesRestore(append(append(selectors(scope, token), "-input-dir", out), extra...), &buf, io.Discard)
		var report struct {
			Files   []estateFilesOutcome  `json:"files"`
			Folders []estateFolderOutcome `json:"folders"`
		}
		if json.Unmarshal(buf.Bytes(), &report) != nil {
			t.Fatalf("estate-files-restore report %v %s", err, buf.Bytes())
		}
		got := map[string]estateFilesOutcome{}
		for _, f := range report.Files {
			got[f.Path] = f
		}
		folders = map[string]estateFolderOutcome{}
		for _, f := range report.Folders {
			folders[f.Path] = f
		}
		return got, err
	}
	// An export without --history records no owners to bring back.
	plain := filepath.Join(dir, "plain")
	if err = os.Mkdir(plain, 0o700); err != nil {
		t.Fatal(err)
	}
	if err = runEstateFilesExport(append(selectors(source, sourceToken), "-output-dir", plain), io.Discard, io.Discard); err != nil {
		t.Fatal(err)
	}
	if err = runEstateFilesRestore(append(selectors(destination, destinationToken), "-input-dir", plain, "-accounts", accountsReport), io.Discard, io.Discard); err == nil || !strings.Contains(err.Error(), "--history") {
		t.Fatal("--accounts with a sheet that records no owners", err)
	}
	// --accounts must be an estate-restore report.
	if err = runEstateFilesRestore(append(selectors(destination, destinationToken), "-input-dir", out, "-accounts", bindingsFile), io.Discard, io.Discard); err == nil || !strings.Contains(err.Error(), "estate-restore") {
		t.Fatal("--accounts with a file that is not an estate-restore report", err)
	}

	first, err := restore(destination, destinationToken, "-accounts", accountsReport)
	if err != nil {
		t.Fatalf("restore: %v %+v", err, first)
	}
	restorer, err := db.Identity(ctx, destination)
	if err != nil {
		t.Fatal(err)
	}
	for p, want := range map[string]estateAttributes{
		"/team/alice.txt": {Outcome: "applied", Owner: "restored", Mode: "0600", OwnerID: newAliceID, SourceOwner: aliceID, Group: "none"},
		"/team/carol.txt": {Outcome: "applied", Owner: "not_mapped", Mode: "0660", OwnerID: restorer.Actor, SourceOwner: carolID, Group: "none"},
		// carol's ledger stays with the restorer, but it names the Team
		// group again, whose members (alice) may read it.
		"/team/finance/ledger.csv": {Outcome: "applied", Owner: "not_mapped", Mode: "0660", OwnerID: restorer.Actor, SourceOwner: carolID,
			Group: "restored", GroupID: newTeamID, SourceGroup: teamID},
	} {
		got := first[p]
		if got.Outcome != "restored" || got.Attributes == nil || *got.Attributes != want {
			t.Fatalf("%s: %+v %+v, want %+v", p, got, got.Attributes, want)
		}
		entry, err := service.StatPath(ctx, destination, p)
		if err != nil || entry.Owner != want.OwnerID || fmt.Sprintf("%04o", entry.Mode) != want.Mode || entry.Group != want.GroupID {
			t.Fatalf("%s in the destination: %+v %v", p, entry, err)
		}
	}
	if a := first["/team/admin.txt"].Attributes; a == nil || a.Mode != "0644" || a.Owner != "not_mapped" || a.OwnerID != restorer.Actor {
		t.Fatalf("/team/admin.txt attributes: %+v", a)
	}
	// Folders come back too, the empty one included, each with its mode;
	// alice's private folder is hers again.
	sourceAdmin, err := db.Identity(ctx, source)
	if err != nil {
		t.Fatal(err)
	}
	for p, want := range map[string]estateAttributes{
		"/team":               {Outcome: "applied", Owner: "not_mapped", Mode: "0777", OwnerID: restorer.Actor, SourceOwner: sourceAdmin.Actor, Group: "none"},
		"/team/alice-private": {Outcome: "applied", Owner: "restored", Mode: "0700", OwnerID: newAliceID, SourceOwner: aliceID, Group: "none"},
		"/team/archive":       {Outcome: "applied", Owner: "not_mapped", Mode: "0755", OwnerID: restorer.Actor, SourceOwner: sourceAdmin.Actor, Group: "none"},
		"/team/finance": {Outcome: "applied", Owner: "not_mapped", Mode: "0770", OwnerID: restorer.Actor, SourceOwner: sourceAdmin.Actor,
			Group: "restored", GroupID: newTeamID, SourceGroup: teamID},
		// Auditors was not brought over: no group, and its group bits
		// narrowed to its other bits (none), never opened to everyone.
		"/team/audit": {Outcome: "applied", Owner: "not_mapped", Mode: "0700", OwnerID: restorer.Actor, SourceOwner: sourceAdmin.Actor,
			Group: "not_mapped", SourceGroup: auditorsID},
	} {
		got := folders[p]
		if got.Outcome != "restored" || got.Attributes == nil || *got.Attributes != want {
			t.Fatalf("folder %s: %+v %+v, want %+v", p, got, got.Attributes, want)
		}
		entry, err := service.StatPath(ctx, destination, p)
		if err != nil || entry.Kind != "dir" || entry.Owner != want.OwnerID || fmt.Sprintf("%04o", entry.Mode) != want.Mode || entry.Group != want.GroupID {
			t.Fatalf("folder %s in the destination: %+v %v", p, entry, err)
		}
	}
	// alice's new account reads her private file; another account cannot.
	read := func(scope store.Scope, p string) error {
		t.Helper()
		_, data, err := service.DownloadPath(ctx, scope, p)
		if err == nil {
			data.Close()
		}
		return err
	}
	if err = read(newAlice, "/team/alice.txt"); err != nil {
		t.Fatal("alice cannot read her own file", err)
	}
	if err = read(newAlice, "/team/alice-private/plan.txt"); err != nil {
		t.Fatal("alice cannot reach her private folder", err)
	}
	_, dave, daveToken := account(destination, "dave", "list", "read", "write", "manage_paths")
	if err = read(dave, "/team/alice.txt"); !errors.Is(err, store.ErrForbidden) {
		t.Fatal("another account reads alice's private file", err)
	}
	if err = read(dave, "/team/alice-private/plan.txt"); !errors.Is(err, store.ErrForbidden) {
		t.Fatal("another account passes through alice's private folder", err)
	}
	// The Team group's member reads the ledger; an account outside it does not.
	if err = read(newAlice, "/team/finance/ledger.csv"); err != nil {
		t.Fatal("a member of the restored Team group cannot read its ledger", err)
	}
	if err = read(dave, "/team/finance/ledger.csv"); !errors.Is(err, store.ErrForbidden) {
		t.Fatal("an account outside the Team group reads its ledger", err)
	}
	if _, err = service.ListPath(ctx, newAlice, "/team/audit", "", 10); !errors.Is(err, store.ErrForbidden) {
		t.Fatal("the folder of a group that was not brought over opened to other accounts", err)
	}

	// A rerun replays every file and changes no attribute.
	again, err := restore(destination, destinationToken, "-accounts", accountsReport)
	if err != nil || again["/team/alice.txt"].Outcome != "replayed" || again["/team/alice.txt"].Attributes.Outcome != "unchanged" || again["/team/carol.txt"].Attributes.Outcome != "unchanged" {
		t.Fatalf("rerun: %v %+v", err, again)
	}
	for p, f := range folders {
		if f.Outcome != "restored" || f.Attributes == nil || f.Attributes.Outcome != "unchanged" {
			t.Fatalf("rerun changed folder %s: %+v %+v", p, f, f.Attributes)
		}
	}
	if entry, err := service.StatPath(ctx, destination, "/team/alice.txt"); err != nil || entry.Owner != newAliceID {
		t.Fatal("a rerun moved alice's file", entry, err)
	}

	// A v2 sheet does not say which entries named a group, so restoring one
	// never guesses: every entry names no group and its group bits are
	// narrowed to its other bits. The same export rewritten as v2 shows it.
	older := filepath.Join(dir, "files-v2")
	if err = os.Mkdir(older, 0o700); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(out, estateFilesManifest))
	var v2 map[string]any
	if err != nil || json.Unmarshal(raw, &v2) != nil {
		t.Fatal("read the v4 sheet", err)
	}
	// v2 knew neither groups nor legal holds.
	v2["schema_version"], v2["profile"] = 2, estateFilesHistory
	delete(v2, "legal_holds")
	for _, list := range []string{"files", "folders"} {
		for _, e := range v2[list].([]any) {
			delete(e.(map[string]any), "group_id")
			delete(e.(map[string]any), "legal_holds")
		}
	}
	for _, b := range v2["bundles"].([]any) {
		name := b.(map[string]any)["name"].(string)
		data, err := os.ReadFile(filepath.Join(out, name))
		if err != nil || os.WriteFile(filepath.Join(older, name), data, 0o600) != nil {
			t.Fatal("copy a bundle", err)
		}
	}
	if raw, err = json.MarshalIndent(v2, "", "  "); err != nil || os.WriteFile(filepath.Join(older, estateFilesManifest), append(raw, '\n'), 0o600) != nil {
		t.Fatal("write the v2 sheet", err)
	}
	if _, err = service.PathCommand(ctx, destination, "owners-v2", store.PathCommand{Operation: "mkdir", Path: "/v2", Mode: &open}); err != nil {
		t.Fatal(err)
	}
	var v2Report bytes.Buffer
	if err = runEstateFilesRestore(append(selectors(destination, destinationToken), "-input-dir", older, "-destination-root", "/v2"), &v2Report, io.Discard); err != nil {
		t.Fatalf("restore the v2 sheet: %v %s", err, v2Report.Bytes())
	}
	var narrowed struct {
		Files   []estateFilesOutcome  `json:"files"`
		Folders []estateFolderOutcome `json:"folders"`
	}
	if err = json.Unmarshal(v2Report.Bytes(), &narrowed); err != nil {
		t.Fatal(err)
	}
	wantModes := map[string]string{"/v2/team": "0777", "/v2/team/finance": "0700", "/v2/team/audit": "0700", "/v2/team/finance/ledger.csv": "0600", "/v2/team/carol.txt": "0600"}
	entries := map[string]*estateAttributes{}
	for _, f := range narrowed.Files {
		entries[f.Path] = f.Attributes
	}
	for _, f := range narrowed.Folders {
		entries[f.Path] = f.Attributes
	}
	checked := 0
	for p, a := range entries {
		if a == nil || a.Group != "unknown" || a.GroupID != "" {
			t.Fatalf("a v2 entry %s kept or guessed a group: %+v", p, a)
		}
		if want, ok := wantModes[p]; ok {
			checked++
			if a.Mode != want {
				t.Fatalf("v2 entry %s mode %s, want %s", p, a.Mode, want)
			}
		}
	}
	if checked != len(wantModes) {
		t.Fatalf("the v2 restore reported %d of the %d entries checked", checked, len(wantModes))
	}

	// Dave, who is not an administrator, restores a copy: the bytes and his
	// own files' modes land, but he may not give alice's file to alice.
	if _, err = service.PathCommand(ctx, destination, "owners-copy", store.PathCommand{Operation: "mkdir", Path: "/copy", Mode: &open}); err != nil {
		t.Fatal(err)
	}
	copied, err := restore(dave, daveToken, "-accounts", accountsReport, "-destination-root", "/copy")
	if err == nil || !strings.Contains(err.Error(), "kept the restorer's owner or mode") {
		t.Fatalf("a non-administrator's restore with owners: %v %+v", err, copied)
	}
	if c := copied["/copy/team/alice.txt"]; c.Outcome != "restored" || c.Attributes == nil || !strings.HasPrefix(c.Attributes.Outcome, "refused") || c.Attributes.Owner != "kept" {
		t.Fatalf("dave gave alice's file away: %+v %+v", c, c.Attributes)
	}
	if c := copied["/copy/team/carol.txt"]; c.Attributes == nil || c.Attributes.Outcome != "applied" || c.Attributes.Mode != "0660" || c.Attributes.Owner != "not_mapped" {
		t.Fatalf("dave's own copy of carol's file: %+v", c.Attributes)
	}
	if f := folders["/copy/team/alice-private"]; f.Attributes == nil || !strings.HasPrefix(f.Attributes.Outcome, "refused") || f.Attributes.Owner != "kept" {
		t.Fatalf("dave gave alice's folder away: %+v", f)
	}
	if f := folders["/copy/team/archive"]; f.Attributes == nil || f.Attributes.Outcome != "applied" || f.Attributes.Mode != "0755" {
		t.Fatalf("dave's copy of the empty archive folder: %+v", f)
	}
	t.Logf("5 files and 5 folders restored after their accounts and groups (Finance names the restored Team group, Audit's unmapped Auditors group is cleared and narrowed to 0700, a v2 sheet narrows every group): alice's private file and 0700 folder given to alice's new account, the empty archive folder made with 0755, carol's file left with the restorer (not mapped, 0660), every mode back; a rerun changed nothing; a non-administrator could not give files or folders away")
}

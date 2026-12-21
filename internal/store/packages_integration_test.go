//go:build integration

package store

import (
	"errors"
	"testing"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestGuestPackagesApproveRetrieveConfineAndDatabaseRefusals(t *testing.T) {
	f := newBrowserFixture(t)
	ctx := f.ctx
	account := func(key, label string, permissions ...string) (string, Scope) {
		t.Helper()
		credential := secure.Digest([]byte("package-" + label + "-credential"))
		id := secure.NewID()
		if _, err := f.db.ChangeAccount(ctx, f.scope, key, AccountCommand{Operation: "create", ID: id, CredentialHash: credential,
			Policy: &AccountPolicy{Label: label, Root: "/", Permissions: permissions}}); err != nil {
			t.Fatal(err)
		}
		return id, Scope{Tenant: f.scope.Tenant, Partner: f.scope.Partner, TokenHash: credential}
	}
	// The sender may also approve, to prove approval of one's own package is
	// impossible; the approver may not deliver; a bystander may approve but
	// was not named.
	senderID, sender := account("create-sender", "sender", "read", "write", "list", "deliver", "inspect", "workflow_approve")
	approverID, approver := account("create-approver", "approver", "read", "list", "inspect", "workflow_approve")
	bystanderID, bystander := account("create-bystander", "bystander", "read", "list", "inspect", "workflow_approve")
	noApproveID, _ := account("create-no-approve", "no-approve", "read", "list", "inspect")
	accept := func(content string) *File {
		t.Helper()
		tx, err := f.db.Begin(ctx, sender)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Tx.Rollback(ctx)
		file := &File{ID: secure.NewID(), Size: int64(len(content)), SHA256: secure.Digest([]byte(content)), Policy: "integrity-only-v1"}
		if err = tx.Accept(ctx, secure.NewID(), Meaning(file.Size, file.SHA256), file); err != nil {
			t.Fatal(err)
		}
		// Published to a path, so the approver can read it too.
		if _, err = tx.ApplyPathCommand(ctx, "publish-"+file.ID, PathCommand{Operation: "publish", Path: "/" + file.ID, FileID: file.ID}, 1000); err != nil {
			t.Fatal(err)
		}
		if err = tx.Tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		return file
	}
	a, b, c := accept("invoice batch"), accept("packing list"), accept("customs declaration")
	in := PackageInput{Recipient: "Acme receiving desk", ReviewerID: approverID, ExpiresInSeconds: 3600, MaxDownloads: 1,
		Files: []PackageFile{{FileID: a.ID, FileName: "invoices.csv"}, {FileID: b.ID, FileName: "packing.pdf"}, {FileID: c.ID, FileName: "customs.xml"}}}

	// Each invalid input carries exactly one defect.
	for name, edit := range map[string]func(*PackageInput){
		"no files":          func(p *PackageInput) { p.Files = nil },
		"33 files":          func(p *PackageInput) { p.Files = make([]PackageFile, 33) },
		"duplicate name":    func(p *PackageInput) { p.Files[1].FileName = "invoices.csv" },
		"duplicate file":    func(p *PackageInput) { p.Files[1].FileID = a.ID },
		"path in name":      func(p *PackageInput) { p.Files[0].FileName = "../invoices.csv" },
		"bad file id":       func(p *PackageInput) { p.Files[0].FileID = "nope" },
		"bad reviewer id":   func(p *PackageInput) { p.ReviewerID = "nope" },
		"recipient control": func(p *PackageInput) { p.Recipient = "a\nb" },
		"short expiry":      func(p *PackageInput) { p.ExpiresInSeconds = 60 },
		"long expiry":       func(p *PackageInput) { p.ExpiresInSeconds = 31 * 86400 },
		"zero downloads":    func(p *PackageInput) { p.MaxDownloads = 0 },
		"21 downloads":      func(p *PackageInput) { p.MaxDownloads = 21 },
	} {
		bad := in
		bad.Files = append([]PackageFile(nil), in.Files...)
		edit(&bad)
		if _, err := f.db.CreatePackage(ctx, sender, secure.NewID(), bad); !errors.Is(err, ErrPackageInput) {
			t.Fatal("accepted invalid package:", name, err)
		}
	}
	for name, reviewer := range map[string]string{"self": senderID, "no approve permission": noApproveID, "unknown": secure.NewID()} {
		bad := in
		bad.ReviewerID = reviewer
		if _, err := f.db.CreatePackage(ctx, sender, secure.NewID(), bad); !errors.Is(err, ErrPackageReviewer) {
			t.Fatal("ineligible reviewer accepted:", name, err)
		}
	}
	if _, err := f.db.CreatePackage(ctx, approver, "approver-package", in); !errors.Is(err, ErrForbidden) {
		t.Fatal("an account without deliver proposed a package", err)
	}
	// The sender's list of approvers follows the same rule: never the
	// sender, never an account without workflow_approve; only a possible
	// sender may ask.
	approvers, err := f.db.PackageApprovers(ctx, sender)
	if err != nil || approvers.Truncated {
		t.Fatal("approver list", approvers, err)
	}
	listed := map[string]string{}
	for _, a := range approvers.Approvers {
		listed[a.AccountID] = a.Label
	}
	if listed[approverID] != "approver" || listed[bystanderID] != "bystander" {
		t.Fatal("eligible approvers missing", approvers)
	}
	if _, self := listed[senderID]; self {
		t.Fatal("the sender listed as their own approver")
	}
	if _, ineligible := listed[noApproveID]; ineligible {
		t.Fatal("an account without workflow_approve listed")
	}
	if _, err = f.db.PackageApprovers(ctx, approver); !errors.Is(err, ErrForbidden) {
		t.Fatal("an account that cannot send asked for approvers", err)
	}
	issue, err := f.db.CreatePackage(ctx, sender, "package-1", in)
	if err != nil || len(issue.Secret) != 64 || len(issue.Passcode) != 11 || issue.Replayed || issue.Package.Status != "awaiting_approval" ||
		issue.Package.MemberCount != 3 || len(issue.Package.Members) != 3 || issue.Package.TotalSize != a.Size+b.Size+c.Size {
		t.Fatal("issue", issue, err)
	}
	id := issue.Package.ID
	if again, err := f.db.CreatePackage(ctx, sender, "package-1", in); err != nil || !again.Replayed || again.Secret != "" || again.Passcode != "" || again.Package.ID != id {
		t.Fatal("replay must not show secrets again", again, err)
	}
	changed := in
	changed.MaxDownloads = 2
	if _, err = f.db.CreatePackage(ctx, sender, "package-1", changed); !errors.Is(err, ErrConflict) {
		t.Fatal("changed replay", err)
	}

	// The recipient's door.
	open := func(id, secret string) (Scope, error) {
		d, ok := secure.ShareSecretDigest(secret)
		if !ok {
			return Scope{}, ErrPackageNotFound
		}
		return f.db.PackageScope(ctx, f.scope.Tenant, f.scope.Partner, id, d)
	}
	admit := func(id, secret, passcode string, member int) (*PackageContents, string, error) {
		t.Helper()
		scope, err := open(id, secret)
		if err != nil {
			return nil, "", err
		}
		tx, err := f.db.Begin(ctx, scope)
		if err != nil {
			return nil, "", err
		}
		defer tx.Tx.Rollback(ctx)
		contents, _, retrieval, err := tx.AdmitPackage(ctx, id, passcode, member)
		if err != nil {
			return nil, "", err
		}
		return contents, retrieval, tx.Tx.Commit(ctx)
	}
	stream := func(id, secret, retrieval string, sent int64) error {
		t.Helper()
		scope, err := open(id, secret)
		if err != nil {
			return err
		}
		tx, err := f.db.Begin(ctx, scope)
		if err != nil {
			return err
		}
		defer tx.Tx.Rollback(ctx)
		_, _, size, err := tx.StartPackageStream(ctx, id, retrieval)
		if err != nil {
			return err
		}
		if err = tx.PackageReadable(ctx, id, retrieval); err != nil {
			return err
		}
		if err = tx.Tx.Commit(ctx); err != nil {
			return err
		}
		if sent < 0 {
			sent = size
		}
		return f.db.FinishPackageRetrieval(ctx, scope, id, retrieval, sent, size)
	}
	if _, _, err = admit(id, issue.Secret, issue.Passcode, 0); !errors.Is(err, ErrPackagePending) {
		t.Fatal("a package opened before approval", err)
	}

	// Approval: only the named approver, only the exact manifest.
	decision := PackageDecision{ManifestSHA256: issue.Package.ManifestSHA256}
	if _, err = f.db.DecidePackage(ctx, sender, "self-approve", id, true, decision); !errors.Is(err, ErrPackageNotFound) {
		t.Fatal("the sender approved their own package", err)
	}
	if _, err = f.db.DecidePackage(ctx, bystander, "bystander-approve", id, true, decision); !errors.Is(err, ErrPackageNotFound) {
		t.Fatal("an unnamed approver saw or approved the package", err)
	}
	if list, err := f.db.Packages(ctx, bystander); err != nil || len(list) != 0 {
		t.Fatal("bystander list", list, err)
	}
	if _, err = f.db.DecidePackage(ctx, approver, "stale-approve", id, true, PackageDecision{ManifestSHA256: secure.Digest([]byte("other list"))}); !errors.Is(err, ErrPackageManifest) {
		t.Fatal("approval of a different manifest", err)
	}
	if list, err := f.db.Packages(ctx, approver); err != nil || len(list) != 1 || list[0].Role != "reviewer" || list[0].Status != "awaiting_approval" {
		t.Fatal("approver list", list, err)
	}
	approved, err := f.db.DecidePackage(ctx, approver, "approve-1", id, true, decision)
	if err != nil || approved.Package.State != "active" || approved.Package.Status != "available" || approved.Package.DecidedAt == nil {
		t.Fatal("approve", approved, err)
	}
	if again, err := f.db.DecidePackage(ctx, approver, "approve-1", id, true, decision); err != nil || !again.Replayed {
		t.Fatal("approval replay", again, err)
	}
	if _, err = f.db.DecidePackage(ctx, approver, "approve-2", id, false, decision); !errors.Is(err, ErrPackageDecided) {
		t.Fatal("a decided package was decided again", err)
	}

	// The recipient sees this list only, and each member is downloaded alone.
	if _, _, err = admit(id, secure.Digest([]byte("guess")), issue.Passcode, 0); !errors.Is(err, ErrPackageNotFound) {
		t.Fatal("wrong secret", err)
	}
	if _, _, err = admit(id, issue.Secret, "AAAAA-AAAAA", 0); !errors.Is(err, ErrSharePasscode) {
		t.Fatal("wrong passcode", err)
	}
	contents, _, err := admit(id, issue.Secret, issue.Passcode, 0)
	if err != nil || len(contents.Members) != 3 || contents.Members[1].FileName != "packing.pdf" || contents.Members[1].FileSHA256 != b.SHA256 || contents.Members[1].DownloadsRemaining != 1 {
		t.Fatal("contents", contents, err)
	}
	if _, _, err = admit(id, issue.Secret, issue.Passcode, 4); !errors.Is(err, ErrPackageNotFound) {
		t.Fatal("member 4 of 3", err)
	}
	_, r2, err := admit(id, issue.Secret, issue.Passcode, 2)
	if err != nil {
		t.Fatal(err)
	}
	if err = stream(id, issue.Secret, r2, -1); err != nil {
		t.Fatal("stream member 2", err)
	}
	if err = stream(id, issue.Secret, r2, -1); !errors.Is(err, ErrShareTicket) {
		t.Fatal("ticket reuse", err)
	}
	if _, _, err = admit(id, issue.Secret, issue.Passcode, 2); !errors.Is(err, ErrShareUsedUp) {
		t.Fatal("member 2 past its limit", err)
	}
	_, r1, err := admit(id, issue.Secret, issue.Passcode, 1)
	if err != nil {
		t.Fatal(err)
	}
	if err = stream(id, issue.Secret, r1, 3); err != nil {
		t.Fatal("interrupted member 1", err)
	}
	status, err := f.db.PackageStatus(ctx, sender, id)
	if err != nil || status.Downloads != 2 || len(status.Retrievals) != 2 || status.Members[1].Completed != 1 || status.Members[0].Completed != 0 || status.Members[0].Downloads != 1 {
		t.Fatal("status after two downloads", status, err)
	}

	// A second package for the same recipient: one package's secret never
	// opens another, and a share secret opens no package.
	second, err := f.db.CreatePackage(ctx, sender, "package-2", PackageInput{Recipient: "Acme receiving desk", ReviewerID: approverID, ExpiresInSeconds: 3600, MaxDownloads: 1,
		Files: []PackageFile{{FileID: c.ID, FileName: "customs.xml"}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = admit(second.Package.ID, issue.Secret, issue.Passcode, 0); !errors.Is(err, ErrPackageNotFound) {
		t.Fatal("one package's secret opened another", err)
	}
	share, err := f.db.CreateShare(ctx, sender, "share-for-package", ShareInput{FileID: a.ID, FileName: "a.csv", Recipient: "x", ExpiresInSeconds: 3600, MaxDownloads: 1})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = admit(share.Share.ID, share.Secret, share.Passcode, 0); !errors.Is(err, ErrPackageNotFound) {
		t.Fatal("a share link opened a package route", err)
	}
	rejected, err := f.db.DecidePackage(ctx, approver, "reject-2", second.Package.ID, false, PackageDecision{ManifestSHA256: second.Package.ManifestSHA256})
	if err != nil || rejected.Package.State != "rejected" {
		t.Fatal("reject", rejected, err)
	}
	if _, _, err = admit(second.Package.ID, second.Secret, second.Passcode, 0); !errors.Is(err, ErrPackageRejected) {
		t.Fatal("a rejected package opened", err)
	}
	if _, err = f.db.RecallPackage(ctx, sender, "recall-rejected", second.Package.ID); !errors.Is(err, ErrPackageRejected) {
		t.Fatal("recall of a rejected package", err)
	}

	// The approver's authority is part of the package: a change to it closes
	// the package, even mid-flight.
	_, r3, err := admit(id, issue.Secret, issue.Passcode, 3)
	if err != nil {
		t.Fatal(err)
	}
	r3Scope, err := open(id, issue.Secret)
	if err != nil {
		t.Fatal(err)
	}
	accepted := func(name string, err error) {
		t.Helper()
		if err != nil {
			t.Fatalf("control %s: %v", name, err)
		}
	}
	accepted("member 3 starts streaming", func() error {
		tx, err := f.db.Begin(ctx, r3Scope)
		if err != nil {
			return err
		}
		defer tx.Tx.Rollback(ctx)
		if _, _, _, err = tx.StartPackageStream(ctx, id, r3); err != nil {
			return err
		}
		return tx.Tx.Commit(ctx)
	}())
	if _, err = f.db.ChangeAccount(ctx, f.scope, "narrow-approver", AccountCommand{Operation: "update", ID: approverID, ExpectedRevision: 1,
		Policy: &AccountPolicy{Label: "approver", Root: "/", Permissions: []string{"read", "list", "inspect"}}}); err != nil {
		t.Fatal(err)
	}
	if _, _, err = admit(id, issue.Secret, issue.Passcode, 0); !errors.Is(err, ErrShareUnavailable) {
		t.Fatal("a package outlived its approver's authority", err)
	}
	// The next bounded read of the download already in progress stops.
	if err = func() error {
		tx, err := f.db.Begin(ctx, r3Scope)
		if err != nil {
			return err
		}
		defer tx.Tx.Rollback(ctx)
		return tx.PackageReadable(ctx, id, r3)
	}(); !errors.Is(err, ErrShareUnavailable) {
		t.Fatal("a download in progress outlived its approver's authority", err)
	}
	if err = f.db.FinishPackageRetrieval(ctx, r3Scope, id, r3, 0, c.Size); err != nil {
		t.Fatal("record the interruption", err)
	}
	recalled, err := f.db.RecallPackage(ctx, sender, "recall-1", id)
	if err != nil || recalled.Package.State != "recalled" {
		t.Fatal("recall", recalled, err)
	}
	if _, _, err = admit(id, issue.Secret, issue.Passcode, 0); !errors.Is(err, ErrShareRecalled) && !errors.Is(err, ErrShareUnavailable) {
		t.Fatal("a recalled package opened", err)
	}

	// The database refuses forgeries that bypass the Go code. Each sits
	// beside a valid control in a fresh package, so each refusal belongs to
	// its own rule.
	if _, err = f.db.ChangeAccount(ctx, f.scope, "restore-approver", AccountCommand{Operation: "update", ID: approverID, ExpectedRevision: 2,
		Policy: &AccountPolicy{Label: "approver", Root: "/", Permissions: []string{"read", "list", "inspect", "workflow_approve"}}}); err != nil {
		t.Fatal(err)
	}
	attempt := func(scope Scope, work func(tx *Transaction) error) error {
		t.Helper()
		tx, err := f.db.Begin(ctx, scope)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Tx.Rollback(ctx)
		return work(tx)
	}
	refused := func(name, code string, err error) {
		t.Helper()
		var pg *pgconn.PgError
		if !errors.As(err, &pg) || pg.Code != code {
			t.Fatalf("%s was not refused with %s: %v", name, code, err)
		}
	}
	fresh := func(key string, max ...int) *PackageIssue {
		t.Helper()
		limit := 1
		if len(max) == 1 {
			limit = max[0]
		}
		p, err := f.db.CreatePackage(ctx, sender, key, PackageInput{Recipient: "forgery check", ReviewerID: approverID, ExpiresInSeconds: 3600, MaxDownloads: limit,
			Files: []PackageFile{{FileID: a.ID, FileName: "a.csv"}, {FileID: b.ID, FileName: "b.pdf"}}})
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	current := func(tx *Transaction, id string) *packageRow {
		t.Helper()
		r, err := scanPackage(tx.Tx.QueryRow(ctx, `SELECT `+packageColumns+` FROM file_packages WHERE package_id=$1`, id), tx.Actor)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	decide := func(id string, edit func(*Package), extra map[string]any) func(tx *Transaction) error {
		return func(tx *Transaction) error {
			old := current(tx, id)
			next := old.Package
			next.Revision++
			next.State, next.LastOperation = "active", "approve"
			now, err := tx.DatabaseTime(ctx)
			if err != nil {
				return err
			}
			next.DecidedAt = &now
			edit(&next)
			payload := packagePayload(next, 0, "")
			for k, v := range extra {
				payload[k] = v
			}
			event, err := tx.Append(ctx, "FilePackageChanged", id, payload)
			if err != nil {
				return err
			}
			_, err = tx.Tx.Exec(ctx, `UPDATE file_packages SET downloads=$2,failures=$3,state=$4,operation=$5,revision=$6,changed_event_id=$7,decided_at=$8 WHERE package_id=$1`,
				id, next.Downloads, next.Failures, next.State, next.LastOperation, next.Revision, event, next.DecidedAt)
			return err
		}
	}
	p1 := fresh("forge-1")
	refused("an approval with no event", "23514", attempt(approver, func(tx *Transaction) error {
		_, err := tx.Tx.Exec(ctx, `UPDATE file_packages SET state='active',operation='approve',revision=2,decided_at=clock_timestamp() WHERE package_id=$1`, p1.Package.ID)
		return err
	}))
	refused("the sender writing an approval", "23514", attempt(sender, decide(p1.Package.ID, func(*Package) {}, nil)))
	refused("an approval with an extra event key", "23514", attempt(approver, decide(p1.Package.ID, func(*Package) {}, map[string]any{"note": "x"})))
	refused("an approval that also counts a download", "23514", attempt(approver, decide(p1.Package.ID, func(p *Package) { p.Downloads = 1 }, nil)))
	refused("an approval that rewrites the manifest hash", "23514", attempt(approver, decide(p1.Package.ID, func(p *Package) { p.ManifestSHA256 = secure.Digest([]byte("x")) }, nil)))
	refused("a member added after proposal", "23514", attempt(sender, func(tx *Transaction) error {
		_, err := tx.Tx.Exec(ctx, `INSERT INTO file_package_members(tenant_id,partner_id,package_id,ordinal,file_id,file_sha256,file_size,file_name) VALUES($1,$2,$3,3,$4,$5,$6,'c.xml')`,
			f.scope.Tenant, f.scope.Partner, p1.Package.ID, c.ID, c.SHA256, c.Size)
		return err
	}))
	refused("a member renamed", "42501", attempt(sender, func(tx *Transaction) error {
		_, err := tx.Tx.Exec(ctx, `UPDATE file_package_members SET file_name='renamed.csv' WHERE package_id=$1 AND ordinal=1`, p1.Package.ID)
		return err
	}))
	accepted("approval by the named approver", attempt(approver, func(tx *Transaction) error {
		if err := decide(p1.Package.ID, func(*Package) {}, nil)(tx); err != nil {
			return err
		}
		return tx.Tx.Commit(ctx)
	}))
	// Retrieval forgeries on the now-active package.
	retrieve := func(id string, member int, ordinal int, edit func(*Package)) func(tx *Transaction) error {
		return func(tx *Transaction) error {
			old := current(tx, id)
			next := old.Package
			next.Revision++
			next.Downloads++
			next.LastOperation = "retrieve"
			edit(&next)
			retrieval := secure.NewID()
			event, err := tx.Append(ctx, "FilePackageChanged", id, packagePayload(next, member, retrieval))
			if err != nil {
				return err
			}
			if _, err = tx.Tx.Exec(ctx, `UPDATE file_packages SET downloads=$2,failures=$3,state=$4,operation=$5,revision=$6,changed_event_id=$7 WHERE package_id=$1`,
				id, next.Downloads, next.Failures, next.State, next.LastOperation, next.Revision, event); err != nil {
				return err
			}
			_, err = tx.Tx.Exec(ctx, `INSERT INTO file_package_retrievals(tenant_id,partner_id,package_id,member,retrieval_id,ordinal,state,bytes_sent,admitted_event_id,admitted_at) VALUES($1,$2,$3,$4,$5,$6,'admitted',0,$7,clock_timestamp())`,
				f.scope.Tenant, f.scope.Partner, id, member, retrieval, ordinal, event)
			return err
		}
	}
	refused("a download of member 3 of 2", "23514", attempt(sender, retrieve(p1.Package.ID, 3, 1, func(*Package) {})))
	refused("a download counted twice", "23514", attempt(sender, retrieve(p1.Package.ID, 1, 1, func(p *Package) { p.Downloads++ })))
	refused("a download numbered past the member's first", "23514", attempt(sender, retrieve(p1.Package.ID, 1, 2, func(*Package) {})))
	// With two downloads allowed per member, a first download numbered 2 is
	// still within the limit: only the per-member numbering rule refuses it.
	p3 := fresh("forge-3", 2)
	if _, err := f.db.DecidePackage(ctx, approver, "approve-3", p3.Package.ID, true, PackageDecision{ManifestSHA256: p3.Package.ManifestSHA256}); err != nil {
		t.Fatal(err)
	}
	refused("a first download numbered 2 within a limit of 2", "23514", attempt(sender, retrieve(p3.Package.ID, 1, 2, func(*Package) {})))
	accepted("a first download numbered 1 within a limit of 2", attempt(sender, retrieve(p3.Package.ID, 1, 1, func(*Package) {})))
	refused("the approver writing a download", "23514", attempt(approver, retrieve(p1.Package.ID, 1, 1, func(*Package) {})))
	accepted("one download of member 1", attempt(sender, func(tx *Transaction) error {
		if err := retrieve(p1.Package.ID, 1, 1, func(*Package) {})(tx); err != nil {
			return err
		}
		return tx.Tx.Commit(ctx)
	}))
	refused("a second download of member 1 past its limit", "23514", attempt(sender, retrieve(p1.Package.ID, 1, 2, func(*Package) {})))
	accepted("one download of member 2", attempt(sender, retrieve(p1.Package.ID, 2, 1, func(*Package) {})))

	// A proposal written past the Go code whose stored manifest hash does not
	// describe its members, or that is missing a member, cannot be approved:
	// the database recomputes the hash and counts the members itself.
	// claimed is what the hash describes, total the recorded byte total, and
	// inserted how many member rows are written.
	rawPropose := func(corrupt bool, inserted int, claimedCount int, total func(a, b int64) int64) (string, string) {
		t.Helper()
		var id, manifest string
		accepted("raw proposal", attempt(sender, func(tx *Transaction) error {
			var credential, root string
			var reviewerRevision int64
			if err := tx.Tx.QueryRow(ctx, `SELECT token_hash,namespace_root FROM credentials WHERE actor_id=$1`, tx.Actor).Scan(&credential, &root); err != nil {
				return err
			}
			if err := tx.Tx.QueryRow(ctx, `SELECT authority_revision FROM credentials WHERE actor_id=$1`, approverID).Scan(&reviewerRevision); err != nil {
				return err
			}
			secret, secretDigest, passcode, passcodeDigest, err := secure.NewShareSecrets()
			if err != nil {
				return err
			}
			secret.Close()
			passcode.Close()
			now, err := tx.DatabaseTime(ctx)
			if err != nil {
				return err
			}
			now = now.UTC().Truncate(1000)
			members := []PackageMember{{Ordinal: 1, FileID: a.ID, FileSHA256: a.SHA256, FileSize: a.Size, FileName: "a.csv"}, {Ordinal: 2, FileID: b.ID, FileSHA256: b.SHA256, FileSize: b.Size, FileName: "b.pdf"}}
			p := Package{ID: secure.NewID(), SenderID: tx.Actor, ReviewerID: approverID, Recipient: "raw", MemberCount: 2, TotalSize: total(a.Size, b.Size), MaxDownloads: 1,
				CreatedAt: now, ExpiresAt: now.Add(3600e9), State: "pending", Revision: 1, LastOperation: "propose"}
			claimed := members[:claimedCount]
			if corrupt {
				claimed = []PackageMember{members[0], {Ordinal: 2, FileID: b.ID, FileSHA256: b.SHA256, FileSize: b.Size, FileName: "renamed.pdf"}}
			}
			// The hash always states two members, as the row does.
			p.ManifestSHA256 = packageManifestText(p.ID, p.SenderID, p.ReviewerID, "", p.Recipient, p.MaxDownloads, p.ExpiresAt, 2, claimed)
			event, err := tx.Append(ctx, "FilePackageChanged", p.ID, packagePayload(p, 0, ""))
			if err != nil {
				return err
			}
			if _, err = tx.Tx.Exec(ctx, `INSERT INTO file_packages(tenant_id,partner_id,package_id,actor_id,credential_hash,namespace_root,authority_revision,reviewer_id,reviewer_authority_revision,recipient,secret_hash,passcode_hash,member_count,total_size,manifest_sha256,max_downloads,downloads,failures,created_at,expires_at,state,operation,revision,changed_event_id)
				VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,2,$13,$14,1,0,0,$15,$16,'pending','propose',1,$17)`,
				f.scope.Tenant, f.scope.Partner, p.ID, tx.Actor, credential, root, tx.AuthorityRevision, approverID, reviewerRevision, p.Recipient, secretDigest, passcodeDigest,
				p.TotalSize, p.ManifestSHA256, p.CreatedAt, p.ExpiresAt, event); err != nil {
				return err
			}
			for _, m := range members[:inserted] {
				if _, err = tx.Tx.Exec(ctx, `INSERT INTO file_package_members(tenant_id,partner_id,package_id,ordinal,file_id,file_sha256,file_size,file_name) VALUES($1,$2,$3,$4,$5,$6,$7,$8)`,
					f.scope.Tenant, f.scope.Partner, p.ID, m.Ordinal, m.FileID, m.FileSHA256, m.FileSize, m.FileName); err != nil {
					return err
				}
			}
			id, manifest = p.ID, p.ManifestSHA256
			return tx.Tx.Commit(ctx)
		}))
		return id, manifest
	}
	sum := func(a, b int64) int64 { return a + b }
	wrong, wrongManifest := rawPropose(true, 2, 2, sum)
	_, err = f.db.DecidePackage(ctx, approver, "approve-wrong-manifest", wrong, true, PackageDecision{ManifestSHA256: wrongManifest})
	refused("an approval of a manifest hash that does not describe the members", "23514", err)
	// One member row, a hash and byte total that describe exactly that row,
	// but a recorded count of two: only the member count rule can refuse.
	short, shortManifest := rawPropose(false, 1, 1, func(a, _ int64) int64 { return a })
	_, err = f.db.DecidePackage(ctx, approver, "approve-short", short, true, PackageDecision{ManifestSHA256: shortManifest})
	refused("an approval of a package missing a member", "23514", err)
	// Both rows and a matching hash, but a byte total one too high.
	heavy, heavyManifest := rawPropose(false, 2, 2, func(a, b int64) int64 { return a + b + 1 })
	_, err = f.db.DecidePackage(ctx, approver, "approve-heavy", heavy, true, PackageDecision{ManifestSHA256: heavyManifest})
	refused("an approval of a package whose byte total is wrong", "23514", err)
	whole, wholeManifest := rawPropose(false, 2, 2, sum)
	if _, err = f.db.DecidePackage(ctx, approver, "approve-whole", whole, true, PackageDecision{ManifestSHA256: wholeManifest}); err != nil {
		t.Fatal("control: a raw proposal with the right manifest is approved", err)
	}

	// An approval forged by the approver while their authority is stale, and
	// a ticket admitted before the approver's authority changed that cannot
	// start after it.
	_, pending, err := admit(p1.Package.ID, p1.Secret, p1.Passcode, 2)
	if err != nil {
		t.Fatal(err)
	}
	p2 := fresh("forge-2")
	if _, err = f.db.ChangeAccount(ctx, f.scope, "narrow-approver-2", AccountCommand{Operation: "update", ID: approverID, ExpectedRevision: 3,
		Policy: &AccountPolicy{Label: "approver", Root: "/", Permissions: []string{"read", "list", "inspect", "workflow_approve", "audit_read"}}}); err != nil {
		t.Fatal(err)
	}
	if _, err = f.db.DecidePackage(ctx, approver, "approve-stale", p2.Package.ID, true, PackageDecision{ManifestSHA256: p2.Package.ManifestSHA256}); !errors.Is(err, ErrPackageReviewer) {
		t.Fatal("an approver whose authority changed after proposal approved", err)
	}
	refused("an approval at a stale approver authority", "42501", attempt(approver, decide(p2.Package.ID, func(*Package) {}, nil)))
	if err = stream(p1.Package.ID, p1.Secret, pending, -1); !errors.Is(err, ErrShareUnavailable) {
		t.Fatal("a ticket started after its approver's authority changed", err)
	}
	refused("a stream start forged past the Go check", "23514", attempt(func() Scope { s, _ := open(p1.Package.ID, p1.Secret); return s }(), func(tx *Transaction) error {
		event, err := tx.Append(ctx, "FilePackageRetrievalStarted", p1.Package.ID, map[string]any{"retrieval_id": pending})
		if err != nil {
			return err
		}
		_, err = tx.Tx.Exec(ctx, `UPDATE file_package_retrievals SET state='started',started_event_id=$2,started_at=clock_timestamp() WHERE retrieval_id=$1`, pending, event)
		return err
	}))

	// Exact journal: proposals, decisions, retrievals and recalls each left
	// one FilePackageChanged event.
	var changes, started, finished int
	if err = attempt(f.scope, func(tx *Transaction) error {
		return tx.Tx.QueryRow(ctx, `SELECT count(*) FILTER (WHERE kind='FilePackageChanged'),count(*) FILTER (WHERE kind='FilePackageRetrievalStarted'),count(*) FILTER (WHERE kind='FilePackageRetrievalFinished') FROM events`).Scan(&changes, &started, &finished)
	}); err != nil {
		t.Fatal(err)
	}
	// package-1: propose, approve, fail, retrieve x3, recall = 7; package-2:
	// propose, reject = 2; forge-1: propose, approve, retrieve = 3; forge-2:
	// propose = 1; raw proposals: 3, one approved = 4. Streams: member 2
	// and member 1 started and finished.
	// Plus forge-1's member 2 admission = 18 changes; member 3 of package-1
	// also started and was recorded as interrupted.
	// forge-3: propose and approve = 2; one more raw proposal = 1.
	if changes != 21 || started != 3 || finished != 3 {
		t.Fatal("journal", changes, started, finished)
	}
	_ = senderID
}

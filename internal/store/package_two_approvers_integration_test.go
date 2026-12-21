//go:build integration

package store

import (
	"errors"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/jackc/pgx/v5/pgconn"
)

// TestGuestPackagesWithTwoApprovers proves the partner rule that a guest
// package needs two different approvers (189_package_second_approver.sql)
// on real PostgreSQL: only an account manager sets it; a proposal must then
// name two; the first approval signs the package and leaves it shut; only
// the other approver's approval opens it; either may reject; both
// approvers' authority is checked at every retrieval; a package that names
// fewer approvers than the rule in force can neither be approved nor
// opened; and the database refuses each forgery that skips the Go checks.
func TestGuestPackagesWithTwoApprovers(t *testing.T) {
	f := newBrowserFixture(t)
	ctx := f.ctx
	manager := f.scope
	account := func(key, label string, permissions ...string) (string, Scope) {
		t.Helper()
		credential := secure.Digest([]byte("two-approvers-" + label + "-credential"))
		id := secure.NewID()
		if _, err := f.db.ChangeAccount(ctx, manager, key, AccountCommand{Operation: "create", ID: id, CredentialHash: credential,
			Policy: &AccountPolicy{Label: label, Root: "/", Permissions: permissions}}); err != nil {
			t.Fatal(err)
		}
		return id, Scope{Tenant: f.scope.Tenant, Partner: f.scope.Partner, TokenHash: credential}
	}
	_, sender := account("create-sender", "sender", "read", "write", "list", "deliver")
	aliceID, alice := account("create-alice", "alice", "read", "list", "inspect", "workflow_approve")
	bobID, bob := account("create-bob", "bob", "read", "list", "inspect", "workflow_approve")
	_, bystander := account("create-bystander", "bystander", "read", "list", "inspect", "workflow_approve")
	tx, err := f.db.Begin(ctx, sender)
	if err != nil {
		t.Fatal(err)
	}
	file := &File{ID: secure.NewID(), Size: 13, SHA256: secure.Digest([]byte("invoice batch")), Policy: "integrity-only-v1"}
	if err = tx.Accept(ctx, secure.NewID(), Meaning(file.Size, file.SHA256), file); err != nil {
		t.Fatal(err)
	}
	if _, err = tx.ApplyPathCommand(ctx, "publish", PathCommand{Operation: "publish", Path: "/invoices.csv", FileID: file.ID}, 1000); err != nil {
		t.Fatal(err)
	}
	if err = tx.Tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	propose := func(key, second string) (*PackageIssue, error) {
		return f.db.CreatePackage(ctx, sender, key, PackageInput{Recipient: "Acme receiving desk", ReviewerID: aliceID, SecondReviewerID: second,
			ExpiresInSeconds: 3600, MaxDownloads: 3, Files: []PackageFile{{FileID: file.ID, FileName: "invoices.csv"}}})
	}
	decide := func(who Scope, key string, p *PackageIssue, approve bool) (*PackageResult, error) {
		return f.db.DecidePackage(ctx, who, key, p.Package.ID, approve, PackageDecision{ManifestSHA256: p.Package.ManifestSHA256})
	}
	admit := func(p *PackageIssue) error {
		t.Helper()
		d, _ := secure.ShareSecretDigest(p.Secret)
		scope, err := f.db.PackageScope(ctx, f.scope.Tenant, f.scope.Partner, p.Package.ID, d)
		if err != nil {
			return err
		}
		tx, err := f.db.Begin(ctx, scope)
		if err != nil {
			return err
		}
		defer tx.Tx.Rollback(ctx)
		if _, _, _, err = tx.AdmitPackage(ctx, p.Package.ID, p.Passcode, 1); err != nil {
			return err
		}
		return tx.Tx.Commit(ctx)
	}
	setRule := func(key string, expected int64, approvers int) (*PackageApprovalPolicyResult, error) {
		return f.db.SetPackageApprovalPolicy(ctx, manager, key, PackageApprovalPolicyInput{ExpectedRevision: expected, Approvers: approvers})
	}

	// Before any rule: one approver, revision 0. A package approved by one
	// approver now is opened later only while the rule allows it.
	if rule, err := f.db.PackageApprovalPolicy(ctx, sender); err != nil || *rule != (PackageApprovalPolicy{Revision: 0, Approvers: 1}) {
		t.Fatal("default rule", rule, err)
	}
	single, err := propose("single", "")
	if err != nil || single.Package.ApprovalsRequired != 1 || single.Package.SecondReviewerID != "" {
		t.Fatal("one-approver package", single, err)
	}
	if _, err = decide(alice, "approve-single", single, true); err != nil {
		t.Fatal(err)
	}
	waiting, err := propose("single-waiting", "")
	if err != nil {
		t.Fatal(err)
	}

	// Only an account manager sets the rule, naming the revision they read.
	if _, err = f.db.SetPackageApprovalPolicy(ctx, sender, "sender-rule", PackageApprovalPolicyInput{ExpectedRevision: 0, Approvers: 2}); !errors.Is(err, ErrForbidden) {
		t.Fatal("a sender set the rule", err)
	}
	if _, err = setRule("three", 0, 3); !errors.Is(err, ErrPackagePolicyInput) {
		t.Fatal("three approvers accepted", err)
	}
	if _, err = setRule("stale", 1, 2); !errors.Is(err, ErrRevision) {
		t.Fatal("a stale rule revision accepted", err)
	}
	rule, err := setRule("two", 0, 2)
	if err != nil || rule.Replayed || rule.Policy != (PackageApprovalPolicy{Revision: 1, Approvers: 2}) {
		t.Fatal("set two approvers", rule, err)
	}
	if again, err := setRule("two", 0, 2); err != nil || !again.Replayed || again.Policy.Revision != 1 {
		t.Fatal("rule replay", again, err)
	}
	if _, err = setRule("two", 0, 1); !errors.Is(err, ErrConflict) {
		t.Fatal("a reused key with another meaning", err)
	}

	// The rule binds packages already proposed: one approver is no longer
	// enough to open or approve them.
	if err = admit(single); !errors.Is(err, ErrShareUnavailable) {
		t.Fatal("a one-approver package opened under the two-approver rule", err)
	}
	if _, err = decide(alice, "approve-waiting", waiting, true); !errors.Is(err, ErrPackagePolicyChanged) {
		t.Fatal("a one-approver package approved under the two-approver rule", err)
	}

	// New proposals name two different approvers, never the sender.
	if _, err = propose("one-named", ""); !errors.Is(err, ErrPackageSecondApprover) {
		t.Fatal("a proposal with one approver under the two-approver rule", err)
	}
	if _, err = propose("same-twice", aliceID); !errors.Is(err, ErrPackageInput) {
		t.Fatal("the same approver named twice", err)
	}
	if _, err = propose("unknown-second", secure.NewID()); !errors.Is(err, ErrPackageReviewer) {
		t.Fatal("an unknown second approver", err)
	}
	pair, err := propose("pair", bobID)
	if err != nil || pair.Package.ApprovalsRequired != 2 || pair.Package.SecondReviewerID != bobID ||
		pair.Package.ManifestSHA256 != packageManifest(pair.Package.ID, pair.Package.SenderID, aliceID, bobID, pair.Package.Recipient, 3, pair.Package.ExpiresAt, pair.Package.Members) {
		t.Fatal("two-approver package", pair, err)
	}
	if list, err := f.db.Packages(ctx, bob); err != nil || len(list) != 1 || list[0].Role != "reviewer" || list[0].ID != pair.Package.ID {
		t.Fatal("the second approver's list", list, err)
	}
	if list, err := f.db.Packages(ctx, bystander); err != nil || len(list) != 0 {
		t.Fatal("a bystander saw a package", list, err)
	}

	// The first approval signs it and leaves it shut.
	first, err := decide(alice, "alice-approves", pair, true)
	if err != nil || first.Package.State != "pending" || first.Package.Status != "awaiting_approval" || first.Package.FirstApproverID != aliceID ||
		first.Package.FirstApprovedAt == nil || first.Package.DecidedAt != nil {
		t.Fatal("first approval", first, err)
	}
	if err = admit(pair); !errors.Is(err, ErrPackagePending) {
		t.Fatal("opened after one of two approvals", err)
	}
	if _, err = decide(alice, "alice-again", pair, true); !errors.Is(err, ErrPackageAwaitingOther) {
		t.Fatal("one approver approved twice", err)
	}
	if again, err := decide(alice, "alice-approves", pair, true); err != nil || !again.Replayed {
		t.Fatal("first approval replay", again, err)
	}
	// The other approver's approval opens it.
	second, err := decide(bob, "bob-approves", pair, true)
	if err != nil || second.Package.State != "active" || second.Package.Status != "available" || second.Package.DecidedAt == nil || second.Package.FirstApproverID != aliceID {
		t.Fatal("second approval", second, err)
	}
	if err = admit(pair); err != nil {
		t.Fatal("a package approved by both did not open", err)
	}

	// Either approver may reject, before or after the other approved.
	rejectedFirst, err := propose("bob-rejects", bobID)
	if err != nil {
		t.Fatal(err)
	}
	if r, err := decide(bob, "bob-rejects", rejectedFirst, false); err != nil || r.Package.State != "rejected" {
		t.Fatal("the second approver's rejection", r, err)
	}
	changedMind, err := propose("alice-changes-mind", bobID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = decide(alice, "alice-signs", changedMind, true); err != nil {
		t.Fatal(err)
	}
	if r, err := decide(alice, "alice-rejects", changedMind, false); err != nil || r.Package.State != "rejected" {
		t.Fatal("a signed package rejected before the other approval", r, err)
	}
	if _, err = decide(bob, "bob-too-late", changedMind, true); !errors.Is(err, ErrPackageDecided) {
		t.Fatal("approved after a rejection", err)
	}

	// Back to one approver: one-approver packages open again, and a
	// two-approver package still needs both.
	if rule, err = setRule("one", 1, 1); err != nil || rule.Policy.Revision != 2 {
		t.Fatal("back to one", rule, err)
	}
	if err = admit(single); err != nil {
		t.Fatal("a one-approver package under the one-approver rule", err)
	}
	voluntary, err := propose("voluntary", bobID)
	if err != nil || voluntary.Package.ApprovalsRequired != 2 {
		t.Fatal("a second approver named under the one-approver rule", voluntary, err)
	}
	if _, err = decide(bob, "bob-signs-voluntary", voluntary, true); err != nil {
		t.Fatal(err)
	}
	if err = admit(voluntary); !errors.Is(err, ErrPackagePending) {
		t.Fatal("a named second approver was skipped under the one-approver rule", err)
	}

	// Both approvers' authority counts at every retrieval.
	if _, err = f.db.ChangeAccount(ctx, manager, "narrow-bob", AccountCommand{Operation: "update", ID: bobID, ExpectedRevision: 1,
		Policy: &AccountPolicy{Label: "bob", Root: "/", Permissions: []string{"read", "list", "inspect", "workflow_approve", "audit_read"}}}); err != nil {
		t.Fatal(err)
	}
	if err = admit(pair); !errors.Is(err, ErrShareUnavailable) {
		t.Fatal("a package opened after its second approver's authority changed", err)
	}

	// The database refuses forgeries that skip the Go checks.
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
	// write records one change to a package exactly as savePackage does,
	// after edit, with its event.
	write := func(id string, edit func(*Package)) func(tx *Transaction) error {
		return func(tx *Transaction) error {
			old, err := scanPackage(tx.Tx.QueryRow(ctx, `SELECT `+packageColumns+` FROM file_packages WHERE package_id=$1`, id), tx.Actor)
			if err != nil {
				return err
			}
			next := old.Package
			now, err := tx.DatabaseTime(ctx)
			if err != nil {
				return err
			}
			now = now.UTC().Truncate(time.Microsecond)
			next.LastOperation = "approve"
			edit(&next)
			if next.DecidedAt != nil {
				next.DecidedAt = &now
			}
			if next.FirstApprovedAt != nil {
				next.FirstApprovedAt = &now
			}
			_, err = tx.savePackage(ctx, old, next, 0, "")
			return err
		}
	}
	stamp := time.Now()
	if _, err = setRule("two-again", 2, 2); err != nil {
		t.Fatal(err)
	}
	if _, err = f.db.ChangeAccount(ctx, manager, "restore-bob", AccountCommand{Operation: "update", ID: bobID, ExpectedRevision: 2,
		Policy: &AccountPolicy{Label: "bob", Root: "/", Permissions: []string{"read", "list", "inspect", "workflow_approve"}}}); err != nil {
		t.Fatal(err)
	}
	forge, err := propose("forge", bobID)
	if err != nil {
		t.Fatal(err)
	}
	id := forge.Package.ID
	refused("one approval that opens a two-approver package", "23514", attempt(alice, write(id, func(p *Package) { p.State, p.DecidedAt = "active", &stamp })))
	refused("a first approval signed in the other approver's name", "23514", attempt(alice, write(id, func(p *Package) { p.FirstApproverID, p.FirstApprovedAt = bobID, &stamp })))
	// A bystander cannot even see the package, so a direct write changes
	// nothing.
	if err = attempt(bystander, func(tx *Transaction) error {
		tag, err := tx.Tx.Exec(ctx, `UPDATE file_packages SET first_approver_id=$2,first_approved_at=clock_timestamp() WHERE package_id=$1`, id, aliceID)
		if err == nil && tag.RowsAffected() != 0 {
			err = errors.New("a bystander changed a package")
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if _, err = decide(alice, "alice-signs-forge", forge, true); err != nil {
		t.Fatal("control: the first approval", err)
	}
	refused("the first approver opening it alone", "23514", attempt(alice, write(id, func(p *Package) { p.State, p.DecidedAt = "active", &stamp })))
	refused("the second approver rewriting who signed first", "23514", attempt(bob, write(id, func(p *Package) {
		p.State, p.DecidedAt, p.FirstApproverID, p.FirstApprovedAt = "active", &stamp, bobID, &stamp
	})))
	refused("a second approver changed after proposal", "42501", attempt(sender, func(tx *Transaction) error {
		_, err := tx.Tx.Exec(ctx, `UPDATE file_packages SET second_reviewer_id=$2 WHERE package_id=$1`, id, aliceID)
		return err
	}))
	if _, err = decide(bob, "bob-opens-forge", forge, true); err != nil {
		t.Fatal("control: the other approval opens it", err)
	}
	refused("a one-approver package written under the two-approver rule", "23514", attempt(sender, func(tx *Transaction) error {
		var credential, root string
		if err := tx.Tx.QueryRow(ctx, `SELECT token_hash,namespace_root FROM credentials WHERE actor_id=$1`, tx.Actor).Scan(&credential, &root); err != nil {
			return err
		}
		var revision int64
		if err := tx.Tx.QueryRow(ctx, `SELECT authority_revision FROM credentials WHERE actor_id=$1`, aliceID).Scan(&revision); err != nil {
			return err
		}
		now, err := tx.DatabaseTime(ctx)
		if err != nil {
			return err
		}
		now = now.UTC().Truncate(time.Microsecond)
		p := Package{ID: secure.NewID(), SenderID: tx.Actor, ReviewerID: aliceID, Recipient: "raw", MemberCount: 1, TotalSize: file.Size, MaxDownloads: 1,
			CreatedAt: now, ExpiresAt: now.Add(time.Hour), State: "pending", Revision: 1, LastOperation: "propose"}
		p.ManifestSHA256 = packageManifestText(p.ID, p.SenderID, aliceID, "", p.Recipient, 1, p.ExpiresAt, 1, []PackageMember{{Ordinal: 1, FileID: file.ID, FileSHA256: file.SHA256, FileSize: file.Size, FileName: "a.csv"}})
		event, err := tx.Append(ctx, "FilePackageChanged", p.ID, packagePayload(p, 0, ""))
		if err != nil {
			return err
		}
		_, err = tx.Tx.Exec(ctx, `INSERT INTO file_packages(tenant_id,partner_id,package_id,actor_id,credential_hash,namespace_root,authority_revision,reviewer_id,reviewer_authority_revision,recipient,secret_hash,passcode_hash,member_count,total_size,manifest_sha256,max_downloads,downloads,failures,created_at,expires_at,state,operation,revision,changed_event_id)
			VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,'raw',$10,$11,1,$12,$13,1,0,0,$14,$15,'pending','propose',1,$16)`,
			f.scope.Tenant, f.scope.Partner, p.ID, tx.Actor, credential, root, tx.AuthorityRevision, aliceID, revision,
			secure.Digest([]byte("raw secret "+p.ID)), secure.Digest([]byte("raw passcode "+p.ID)), file.Size, p.ManifestSHA256, p.CreatedAt, p.ExpiresAt, event)
		return err
	}))
	refused("a rule written by a sender", "42501", attempt(sender, func(tx *Transaction) error {
		event, err := tx.Append(ctx, "PackageApprovalPolicyChanged", f.scope.Partner, map[string]any{"revision": 4, "approvers": 1})
		if err != nil {
			return err
		}
		_, err = tx.Tx.Exec(ctx, `INSERT INTO package_approval_policies(tenant_id,partner_id,revision,approvers,actor_id,event_id) VALUES($1,$2,4,1,$3,$4)`, f.scope.Tenant, f.scope.Partner, tx.Actor, event)
		return err
	}))
	refused("a rule rewritten in place", "42501", attempt(manager, func(tx *Transaction) error {
		_, err := tx.Tx.Exec(ctx, `UPDATE package_approval_policies SET approvers=1 WHERE revision=3`)
		return err
	}))
	refused("a rule revision skipped", "23514", attempt(manager, func(tx *Transaction) error {
		event, err := tx.Append(ctx, "PackageApprovalPolicyChanged", f.scope.Partner, map[string]any{"revision": 9, "approvers": 1})
		if err != nil {
			return err
		}
		_, err = tx.Tx.Exec(ctx, `INSERT INTO package_approval_policies(tenant_id,partner_id,revision,approvers,actor_id,event_id) VALUES($1,$2,9,1,$3,$4)`, f.scope.Tenant, f.scope.Partner, tx.Actor, event)
		return err
	}))
}

package store

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/jackc/pgx/v5"
)

// Guest packages (090_file_packages.sql, 189_package_second_approver.sql).
// A package is a share link for a fixed list of 1 to 32 exact file
// revisions, and it opens only after a second, named account approves that
// exact list; a partner whose rule needs two approvers names two, and the
// package opens only when both have approved. The recipient has no
// account: the link secret and a passcode are their only authority, and they
// reach this one package's list and nothing else. Every retrieval runs on the
// sender's own current credential and also needs the approver's authority to
// be unchanged, so neither person's departure leaves a working package.

var (
	ErrPackageInput    = errors.New("invalid package command")
	ErrPackageNotFound = errors.New("no package matches")
	ErrPackagePending  = errors.New("this package is waiting for approval")
	ErrPackageRejected = errors.New("this package was rejected by its approver")
	ErrPackageDecided  = errors.New("this package was already decided or closed")
	ErrPackageManifest = errors.New("the package changed since it was reviewed")
	ErrPackageReviewer = errors.New("the named approver cannot approve this package")
	ErrPackageNotReady = errors.New("this package's email is not confirmed sent yet")
	// ErrPackageSecondApprover: the partner's rule needs two different
	// approvers and the proposal named one.
	ErrPackageSecondApprover = errors.New("this partner's packages need a second, different approver")
	// ErrPackageAwaitingOther: the caller already approved; the package
	// waits for the other approver.
	ErrPackageAwaitingOther = errors.New("you approved this package; it waits for the other approver")
	// ErrPackagePolicyChanged: the partner now needs more approvers than
	// this package names, so it can no longer be approved or opened.
	ErrPackagePolicyChanged = errors.New("this partner now needs more approvers than this package names")
	ErrPackagePolicyInput   = errors.New("invalid package approval rule")
)

const (
	PackageMaxMembers = 32
	packageListLimit  = 100
)

type PackageFile struct {
	FileID   string `json:"file_id"`
	FileName string `json:"file_name"`
}

type PackageInput struct {
	Recipient  string `json:"recipient"`
	ReviewerID string `json:"reviewer_id"`
	// SecondReviewerID names a second, different approver. A partner whose
	// rule needs two approvers requires it; with the one-approver rule it
	// may still be given, and then both must approve.
	SecondReviewerID string        `json:"second_reviewer_id,omitempty"`
	ExpiresInSeconds int64         `json:"expires_in_seconds"`
	MaxDownloads     int           `json:"max_downloads"`
	Files            []PackageFile `json:"files"`
	// MailTo asks freightctl to email the package link to this address
	// itself (CreateMailedPackage). The passcode never goes in that email.
	MailTo string `json:"mail_to,omitempty"`
}

type PackageDecision struct {
	ManifestSHA256 string `json:"manifest_sha256"`
}

// PackageRetrieval is one download of one member. Like a share link's, an
// interrupted download may resume (migration 190): Resumes counts how often
// it continued, and BytesTotal is every byte streamed by every attempt
// (bytes resent after a break are counted again). Both are omitted for a
// retrieval never resumed.
type PackageRetrieval struct {
	ID         string     `json:"id"`
	Ordinal    int        `json:"ordinal"`
	State      string     `json:"state"`
	BytesSent  int64      `json:"bytes_sent"`
	Resumes    int        `json:"resumes,omitempty"`
	BytesTotal int64      `json:"bytes_total,omitempty"`
	AdmittedAt time.Time  `json:"admitted_at"`
	StartedAt  *time.Time `json:"started_at,omitempty"`
	FinishedAt *time.Time `json:"finished_at,omitempty"`
	Member     int        `json:"member"`
}

// PackageMember is one line of the list on the lid.
type PackageMember struct {
	Ordinal    int    `json:"ordinal"`
	FileID     string `json:"file_id"`
	FileSHA256 string `json:"file_sha256"`
	FileSize   int64  `json:"file_size"`
	FileName   string `json:"file_name"`
	Downloads  int    `json:"downloads"`
	Completed  int    `json:"completed_retrievals"`
}

// Package is the sender's and approver's view. Role says which of the two
// the caller is. Status is derived: awaiting_approval, available, expired,
// used_up, rejected, locked or recalled.
type Package struct {
	ID         string `json:"id"`
	Role       string `json:"role"`
	SenderID   string `json:"sender_id"`
	ReviewerID string `json:"reviewer_id"`
	// SecondReviewerID is a two-approver package's second approver.
	SecondReviewerID string `json:"second_reviewer_id,omitempty"`
	// ApprovalsRequired is how many approvers the package names (1 or 2).
	ApprovalsRequired int `json:"approvals_required"`
	// FirstApproverID and FirstApprovedAt record which of two approvers
	// approved first; the package opens when the other approves too.
	FirstApproverID string             `json:"first_approver_id,omitempty"`
	FirstApprovedAt *time.Time         `json:"first_approved_at,omitempty"`
	Recipient       string             `json:"recipient"`
	ManifestSHA256  string             `json:"manifest_sha256"`
	MemberCount     int                `json:"member_count"`
	TotalSize       int64              `json:"total_size"`
	MaxDownloads    int                `json:"max_downloads"`
	Downloads       int                `json:"downloads"`
	Failures        int                `json:"passcode_failures"`
	CreatedAt       time.Time          `json:"created_at"`
	ExpiresAt       time.Time          `json:"expires_at"`
	DecidedAt       *time.Time         `json:"decided_at,omitempty"`
	State           string             `json:"state"`
	Status          string             `json:"status"`
	Revision        int64              `json:"revision"`
	LastOperation   string             `json:"last_operation"`
	Members         []PackageMember    `json:"members,omitempty"`
	Retrievals      []PackageRetrieval `json:"retrievals,omitempty"`
	// Mail is freightctl's own email of the link, shown to the sender; the
	// package cannot be retrieved until it is "sent".
	Mail *ShareMail `json:"mail,omitempty"`
}

// PackageIssue is shown once to the sender. The link secret and passcode are
// not stored and cannot be shown again; a replay returns the package without
// them.
type PackageIssue struct {
	Package  Package `json:"package"`
	Secret   string  `json:"link_secret,omitempty"`
	Passcode string  `json:"passcode,omitempty"`
	Replayed bool    `json:"replayed"`
	// notification is the Message-ID a mailed package's email carries.
	notification string
}

// MailNotification is the Message-ID recorded for a freshly mailed package,
// or "" when freightctl was not asked to email it.
func (i *PackageIssue) MailNotification() string { return i.notification }

type PackageResult struct {
	Package  Package `json:"package"`
	Replayed bool    `json:"replayed"`
}

const packageColumns = `package_id::text,actor_id::text,reviewer_id::text,recipient,manifest_sha256,member_count,total_size,max_downloads,downloads,failures,created_at,expires_at,decided_at,state,revision,operation,passcode_hash,clock_timestamp(),
	coalesce(second_reviewer_id::text,''),coalesce(first_approver_id::text,''),first_approved_at`

type packageRow struct {
	Package
	passcode string
	now      time.Time
}

func scanPackage(row pgx.Row, actor string) (*packageRow, error) {
	r := &packageRow{}
	err := row.Scan(&r.ID, &r.SenderID, &r.ReviewerID, &r.Recipient, &r.ManifestSHA256, &r.MemberCount, &r.TotalSize, &r.MaxDownloads, &r.Downloads, &r.Failures,
		&r.CreatedAt, &r.ExpiresAt, &r.DecidedAt, &r.State, &r.Revision, &r.LastOperation, &r.passcode, &r.now, &r.SecondReviewerID, &r.FirstApproverID, &r.FirstApprovedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrPackageNotFound
	}
	if err != nil {
		return nil, err
	}
	r.CreatedAt, r.ExpiresAt = r.CreatedAt.UTC(), r.ExpiresAt.UTC()
	for _, at := range []**time.Time{&r.DecidedAt, &r.FirstApprovedAt} {
		if *at != nil {
			u := (*at).UTC()
			*at = &u
		}
	}
	r.ApprovalsRequired = 1
	if r.SecondReviewerID != "" {
		r.ApprovalsRequired = 2
	}
	r.Role = "sender"
	if actor == r.ReviewerID || actor == r.SecondReviewerID {
		r.Role = "reviewer"
	}
	r.Status = r.State
	switch {
	case r.State == "pending":
		r.Status = "awaiting_approval"
		if !r.now.Before(r.ExpiresAt) {
			r.Status = "expired"
		}
	case r.State == "active" && !r.now.Before(r.ExpiresAt):
		r.Status = "expired"
	case r.State == "active" && r.Downloads >= r.MaxDownloads*r.MemberCount:
		r.Status = "used_up"
	case r.State == "active":
		r.Status = "available"
	}
	return r, nil
}

func (r *packageRow) usable() error {
	switch r.Status {
	case "available":
		return nil
	case "awaiting_approval":
		return ErrPackagePending
	case "rejected":
		return ErrPackageRejected
	case "expired":
		return ErrShareExpired
	case "used_up":
		return ErrShareUsedUp
	case "recalled":
		return ErrShareRecalled
	case "locked":
		return ErrShareLocked
	}
	return ErrShareUnavailable
}

// packageManifest is the exact text freightctl_file_package_manifest hashes.
// File names and the recipient hold no control characters, so tabs and
// newlines separate fields without ambiguity. A two-approver package's text
// (v2) names both approvers; a one-approver package keeps its v1 text.
func packageManifest(id, sender, reviewer, second, recipient string, maxDownloads int, expires time.Time, members []PackageMember) string {
	return packageManifestText(id, sender, reviewer, second, recipient, maxDownloads, expires, len(members), members)
}

func packageManifestText(id, sender, reviewer, second, recipient string, maxDownloads int, expires time.Time, count int, members []PackageMember) string {
	var b strings.Builder
	if second == "" {
		b.WriteString("freightctl-package-v1\n" + id + "\n" + sender + "\n" + reviewer + "\n")
	} else {
		b.WriteString("freightctl-package-v2\n" + id + "\n" + sender + "\n" + reviewer + "\n" + second + "\n")
	}
	b.WriteString(recipient + "\n" + strconv.Itoa(maxDownloads) + "\n" +
		strconv.FormatInt(expires.UnixMicro(), 10) + "\n" + strconv.Itoa(count) + "\n")
	for _, m := range members {
		b.WriteString(strconv.Itoa(m.Ordinal) + "\t" + m.FileID + "\t" + m.FileSHA256 + "\t" + strconv.FormatInt(m.FileSize, 10) + "\t" + m.FileName + "\n")
	}
	return secure.Digest([]byte(b.String()))
}

func (t *Transaction) packageMembers(ctx context.Context, id string) ([]PackageMember, error) {
	rows, err := t.Tx.Query(ctx, `SELECT m.ordinal,m.file_id::text,m.file_sha256,m.file_size,m.file_name,
		(SELECT count(*) FROM file_package_retrievals r WHERE (r.tenant_id,r.partner_id,r.package_id,r.member)=(m.tenant_id,m.partner_id,m.package_id,m.ordinal)),
		(SELECT count(*) FROM file_package_retrievals r WHERE (r.tenant_id,r.partner_id,r.package_id,r.member)=(m.tenant_id,m.partner_id,m.package_id,m.ordinal) AND r.state='completed')
		FROM file_package_members m WHERE m.package_id=$1 ORDER BY m.ordinal LIMIT $2`, id, PackageMaxMembers)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []PackageMember{}
	for rows.Next() {
		var m PackageMember
		if err = rows.Scan(&m.Ordinal, &m.FileID, &m.FileSHA256, &m.FileSize, &m.FileName, &m.Downloads, &m.Completed); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

func (t *Transaction) packageRetrievals(ctx context.Context, id string) ([]PackageRetrieval, error) {
	rows, err := t.Tx.Query(ctx, `SELECT retrieval_id::text,member,ordinal,state,bytes_sent,resumes,bytes_total,admitted_at,started_at,finished_at FROM file_package_retrievals WHERE package_id=$1 ORDER BY admitted_at,member,ordinal LIMIT $2`,
		id, PackageMaxMembers*ShareMaxDownloads)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []PackageRetrieval{}
	for rows.Next() {
		var r PackageRetrieval
		if err = rows.Scan(&r.ID, &r.Member, &r.Ordinal, &r.State, &r.BytesSent, &r.Resumes, &r.BytesTotal, &r.AdmittedAt, &r.StartedAt, &r.FinishedAt); err != nil {
			return nil, err
		}
		if r.Resumes == 0 {
			r.BytesTotal = 0
		}
		r.AdmittedAt = r.AdmittedAt.UTC()
		for _, at := range []**time.Time{&r.StartedAt, &r.FinishedAt} {
			if *at != nil {
				u := (*at).UTC()
				*at = &u
			}
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// packageReviewerCurrent asks the database's own rule whether the approver
// named at proposal still holds the authority recorded then.
func (t *Transaction) packageReviewerCurrent(ctx context.Context, id string) (bool, error) {
	var ok bool
	err := t.Tx.QueryRow(ctx, `SELECT freightctl_file_package_reviewer_current(k) FROM file_packages k WHERE package_id=$1`, id).Scan(&ok)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, ErrPackageNotFound
	}
	return ok, err
}

func packagePayload(p Package, member int, retrieval string) map[string]any {
	var r, m any
	if retrieval != "" {
		r, m = retrieval, member
	}
	var second, first any
	if p.SecondReviewerID != "" {
		second = p.SecondReviewerID
	}
	if p.FirstApproverID != "" {
		first = p.FirstApproverID
	}
	return map[string]any{"package_id": p.ID, "reviewer_id": p.ReviewerID, "second_reviewer_id": second, "first_approver_id": first, "recipient": p.Recipient,
		"manifest_sha256": p.ManifestSHA256, "member_count": p.MemberCount, "max_downloads": p.MaxDownloads, "downloads": p.Downloads, "failures": p.Failures,
		"expires_at": p.ExpiresAt, "state": p.State, "operation": p.LastOperation, "revision": p.Revision, "member": m, "retrieval_id": r}
}

// savePackage appends the exact FilePackageChanged event the database guard
// compares with the row, then updates the row.
func (t *Transaction) savePackage(ctx context.Context, old *packageRow, next Package, member int, retrieval string) (string, error) {
	next.Revision = old.Revision + 1
	event, err := t.Append(ctx, "FilePackageChanged", old.ID, packagePayload(next, member, retrieval))
	if err != nil {
		return "", err
	}
	_, err = t.Tx.Exec(ctx, `UPDATE file_packages SET downloads=$2,failures=$3,state=$4,operation=$5,revision=$6,changed_event_id=$7,decided_at=$8,
		first_approver_id=nullif($9,'')::uuid,first_approved_at=$10 WHERE package_id=$1`,
		old.ID, next.Downloads, next.Failures, next.State, next.LastOperation, next.Revision, event, next.DecidedAt, next.FirstApproverID, next.FirstApprovedAt)
	return event, err
}

// PackageApprover is a colleague who can approve packages: their account
// ID and the label an administrator gave the account.
type PackageApprover struct {
	AccountID string `json:"account_id"`
	Label     string `json:"label"`
}

// PackageApproverList is the sender's choice of approvers; Truncated says
// more exist than PackageMaxApprovers (type an account ID for those).
type PackageApproverList struct {
	Approvers []PackageApprover `json:"approvers"`
	Truncated bool              `json:"truncated"`
}

// PackageMaxApprovers bounds the list a sender is shown.
const PackageMaxApprovers = 200

// PackageApprovers lists the accounts a sender could name as approver: the
// same rule the proposal checks (another current account at the partner
// root with read, inspect and workflow_approve), sorted by label. Only a
// possible sender (read and deliver; never a guest) may ask. Whether the
// approver can read the chosen files is checked when the package is
// proposed, as before.
func (s *Store) PackageApprovers(ctx context.Context, scope Scope) (*PackageApproverList, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	t, err := s.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	for _, p := range []string{"read", "deliver"} {
		if err = t.Require(p); err != nil {
			return nil, err
		}
	}
	rows, err := t.Tx.Query(ctx, `SELECT actor_id::text,account_label FROM credentials WHERE actor_id<>$1 AND namespace_root='/' AND revoked_at IS NULL
		AND (expires_at IS NULL OR expires_at>clock_timestamp()) AND permissions @> ARRAY['read','inspect','workflow_approve']::text[]
		ORDER BY lower(account_label),actor_id LIMIT $2`, t.Actor, PackageMaxApprovers+1)
	if err != nil {
		return nil, err
	}
	out := &PackageApproverList{Approvers: []PackageApprover{}}
	for rows.Next() {
		var a PackageApprover
		if err = rows.Scan(&a.AccountID, &a.Label); err != nil {
			rows.Close()
			return nil, err
		}
		out.Approvers = append(out.Approvers, a)
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		return nil, err
	}
	if len(out.Approvers) > PackageMaxApprovers {
		out.Approvers, out.Truncated = out.Approvers[:PackageMaxApprovers], true
	}
	return out, t.Tx.Commit(ctx)
}

func (t *Transaction) packageBegin(ctx context.Context, key string, permissions ...string) error {
	if !ValidBrowserOperationKey(key) {
		return ErrPackageInput
	}
	for _, p := range permissions {
		if err := t.Require(p); err != nil {
			return err
		}
	}
	_, err := t.Tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, t.Scope.Tenant+":"+t.Scope.Partner+":"+t.Actor+":packages")
	return err
}

func (t *Transaction) packageReplay(ctx context.Context, key, meaning string, out any) (bool, error) {
	var prior string
	var result []byte
	err := t.Tx.QueryRow(ctx, `SELECT request_hash,result FROM file_package_commands WHERE actor_id=$1 AND request_key=$2`, t.Actor, key).Scan(&prior, &result)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if prior != meaning {
		return false, ErrConflict
	}
	if json.Unmarshal(result, out) != nil {
		return false, ErrIsolation
	}
	return true, nil
}

func (t *Transaction) packageReceipt(ctx context.Context, key, meaning, id, event string) error {
	b, err := json.Marshal(map[string]string{"package_id": id})
	if err != nil {
		return err
	}
	_, err = t.Tx.Exec(ctx, `INSERT INTO file_package_commands(tenant_id,partner_id,actor_id,request_key,request_hash,package_id,event_id,result) VALUES($1,$2,$3,$4,$5,$6,$7,$8)`,
		t.Scope.Tenant, t.Scope.Partner, t.Actor, key, meaning, id, event, b)
	return err
}

// visiblePackage reads a package the caller sent or must review, with its
// members and every retrieval attempt.
func (t *Transaction) visiblePackage(ctx context.Context, id string, lock bool) (*packageRow, error) {
	q := `SELECT ` + packageColumns + ` FROM file_packages WHERE package_id=$1 AND (actor_id=$2 OR reviewer_id=$2 OR second_reviewer_id=$2)`
	if lock {
		q += ` FOR UPDATE`
	}
	r, err := scanPackage(t.Tx.QueryRow(ctx, q, id, t.Actor), t.Actor)
	if err != nil {
		return nil, err
	}
	if r.Members, err = t.packageMembers(ctx, id); err != nil {
		return nil, err
	}
	return r, nil
}

func (t *Transaction) packageDetail(ctx context.Context, id string) (*Package, error) {
	r, err := t.visiblePackage(ctx, id, false)
	if err != nil {
		return nil, err
	}
	if r.Retrievals, err = t.packageRetrievals(ctx, id); err != nil {
		return nil, err
	}
	return &r.Package, nil
}

// CreatePackage proposes a package of revisions the sender can read now, for
// a named approver. The link secret and passcode are returned once.
func (s *Store) CreatePackage(ctx context.Context, scope Scope, key string, in PackageInput) (*PackageIssue, error) {
	if in.MailTo != "" {
		return nil, ErrPackageInput
	}
	return s.createPackage(ctx, scope, key, in, "")
}

// CreateMailedPackage proposes a package that freightctl will email to
// in.MailTo: the package and its "sending" attempt commit together, and it
// cannot be retrieved until SettlePackageMail records the relay's
// acceptance (and, as always, the approver approves). domain names the mail
// system in the Message-ID.
func (s *Store) CreateMailedPackage(ctx context.Context, scope Scope, key string, in PackageInput, domain string) (*PackageIssue, error) {
	if !ValidMailAddress(in.MailTo) || !ValidMailAddress("links@"+domain) {
		return nil, ErrPackageInput
	}
	return s.createPackage(ctx, scope, key, in, domain)
}

func (s *Store) createPackage(ctx context.Context, scope Scope, key string, in PackageInput, domain string) (*PackageIssue, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	if !validRecipient(in.Recipient) || !ValidID(in.ReviewerID) || in.SecondReviewerID != "" && (!ValidID(in.SecondReviewerID) || strings.EqualFold(in.SecondReviewerID, in.ReviewerID)) ||
		in.MaxDownloads < 1 || in.MaxDownloads > ShareMaxDownloads ||
		in.ExpiresInSeconds < int64(ShareMinLifetime/time.Second) || in.ExpiresInSeconds > int64(ShareMaxLifetime/time.Second) ||
		len(in.Files) < 1 || len(in.Files) > PackageMaxMembers {
		return nil, ErrPackageInput
	}
	names, files := map[string]bool{}, map[string]bool{}
	for _, f := range in.Files {
		if !ValidID(f.FileID) || !ValidShareFileName(f.FileName) || names[f.FileName] || files[strings.ToLower(f.FileID)] {
			return nil, ErrPackageInput
		}
		names[f.FileName], files[strings.ToLower(f.FileID)] = true, true
	}
	t, err := s.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	if err = t.packageBegin(ctx, key, "read", "deliver"); err != nil {
		return nil, err
	}
	b, _ := json.Marshal(in)
	meaning := secure.Digest(append([]byte("package-create.v1\x00"), b...))
	var prior struct {
		ID string `json:"package_id"`
	}
	if replayed, err := t.packageReplay(ctx, key, meaning, &prior); err != nil || replayed {
		if err != nil {
			return nil, err
		}
		p, err := t.packageDetail(ctx, prior.ID)
		if err != nil {
			return nil, err
		}
		if p.Mail, err = t.packageMail(ctx, p.ID); err != nil {
			return nil, err
		}
		return &PackageIssue{Package: *p, Replayed: true}, t.Tx.Commit(ctx)
	}
	required, err := t.packageApprovers(ctx)
	if err != nil {
		return nil, err
	}
	if required > 1 && in.SecondReviewerID == "" {
		return nil, ErrPackageSecondApprover
	}
	approver := func(id string) (string, int64, error) {
		var reviewer string
		var revision int64
		err := t.Tx.QueryRow(ctx, `SELECT actor_id::text,authority_revision FROM credentials WHERE actor_id=$1 AND actor_id<>$2 AND namespace_root='/' AND revoked_at IS NULL
			AND (expires_at IS NULL OR expires_at>clock_timestamp()) AND permissions @> ARRAY['read','inspect','workflow_approve']::text[]`, id, t.Actor).Scan(&reviewer, &revision)
		if errors.Is(err, pgx.ErrNoRows) {
			return "", 0, ErrPackageReviewer
		}
		return reviewer, revision, err
	}
	reviewer, reviewerRevision, err := approver(in.ReviewerID)
	if err != nil {
		return nil, err
	}
	var second any
	var secondRevision any
	if in.SecondReviewerID != "" {
		id, revision, err := approver(in.SecondReviewerID)
		if err != nil {
			return nil, err
		}
		second, secondRevision = id, revision
	}
	members := make([]PackageMember, 0, len(in.Files))
	var total int64
	for i, in := range in.Files {
		if err = t.FileAccessible(ctx, in.FileID); err != nil {
			return nil, err
		}
		f, err := t.File(ctx, in.FileID)
		if err != nil {
			return nil, err
		}
		members = append(members, PackageMember{Ordinal: i + 1, FileID: f.ID, FileSHA256: f.SHA256, FileSize: f.Size, FileName: in.FileName})
		total += f.Size
	}
	var open int
	if err = t.Tx.QueryRow(ctx, `SELECT count(*) FROM file_packages WHERE actor_id=$1 AND state IN ('pending','active','locked') AND expires_at>clock_timestamp()`, t.Actor).Scan(&open); err != nil {
		return nil, err
	}
	if open >= ShareMaxOpen {
		return nil, ErrShareLimit
	}
	var credential, root string
	if err = t.Tx.QueryRow(ctx, `SELECT token_hash,namespace_root FROM credentials WHERE actor_id=$1`, t.Actor).Scan(&credential, &root); err != nil {
		return nil, err
	}
	now, err := t.DatabaseTime(ctx)
	if err != nil {
		return nil, err
	}
	now = now.UTC().Truncate(time.Microsecond)
	secret, secretDigest, passcode, passcodeDigest, err := secure.NewShareSecrets()
	if err != nil {
		return nil, err
	}
	defer secret.Close()
	defer passcode.Close()
	p := Package{ID: secure.NewID(), Role: "sender", SenderID: t.Actor, ReviewerID: reviewer, ApprovalsRequired: 1, Recipient: in.Recipient, MemberCount: len(members), TotalSize: total,
		MaxDownloads: in.MaxDownloads, CreatedAt: now, ExpiresAt: now.Add(time.Duration(in.ExpiresInSeconds) * time.Second), State: "pending", Status: "awaiting_approval",
		Revision: 1, LastOperation: "propose"}
	if second != nil {
		p.SecondReviewerID, p.ApprovalsRequired = second.(string), 2
	}
	p.ManifestSHA256 = packageManifest(p.ID, p.SenderID, p.ReviewerID, p.SecondReviewerID, p.Recipient, p.MaxDownloads, p.ExpiresAt, members)
	event, err := t.Append(ctx, "FilePackageChanged", p.ID, packagePayload(p, 0, ""))
	if err != nil {
		return nil, err
	}
	if _, err = t.Tx.Exec(ctx, `INSERT INTO file_packages(tenant_id,partner_id,package_id,actor_id,credential_hash,namespace_root,authority_revision,reviewer_id,reviewer_authority_revision,recipient,secret_hash,passcode_hash,member_count,total_size,manifest_sha256,max_downloads,downloads,failures,created_at,expires_at,state,operation,revision,changed_event_id,second_reviewer_id,second_reviewer_authority_revision)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,0,0,$17,$18,'pending','propose',1,$19,$20,$21)`,
		t.Scope.Tenant, t.Scope.Partner, p.ID, t.Actor, credential, root, t.AuthorityRevision, reviewer, reviewerRevision, p.Recipient, secretDigest, passcodeDigest,
		p.MemberCount, p.TotalSize, p.ManifestSHA256, p.MaxDownloads, p.CreatedAt, p.ExpiresAt, event, second, secondRevision); err != nil {
		return nil, err
	}
	for _, m := range members {
		if _, err = t.Tx.Exec(ctx, `INSERT INTO file_package_members(tenant_id,partner_id,package_id,ordinal,file_id,file_sha256,file_size,file_name) VALUES($1,$2,$3,$4,$5,$6,$7,$8)`,
			t.Scope.Tenant, t.Scope.Partner, p.ID, m.Ordinal, m.FileID, m.FileSHA256, m.FileSize, m.FileName); err != nil {
			return nil, err
		}
	}
	if err = t.packageReceipt(ctx, key, meaning, p.ID, event); err != nil {
		return nil, err
	}
	notification := ""
	if in.MailTo != "" {
		notification = "<" + secure.NewID() + "@" + domain + ">"
		started, err := t.Append(ctx, "FilePackageMailStarted", p.ID, map[string]string{"package_id": p.ID, "address": in.MailTo, "notification_id": notification})
		if err != nil {
			return nil, err
		}
		if _, err = t.Tx.Exec(ctx, `INSERT INTO file_package_mails(tenant_id,partner_id,package_id,actor_id,address,notification_id,state,outcome,started_event_id)
			VALUES($1,$2,$3,$4,$5,$6,'sending','',$7)`, t.Scope.Tenant, t.Scope.Partner, p.ID, t.Actor, in.MailTo, notification, started); err != nil {
			return nil, err
		}
		p.Mail = &ShareMail{Address: in.MailTo, State: "sending"}
	}
	if err = t.Tx.Commit(ctx); err != nil {
		return nil, err
	}
	p.Members = members
	return &PackageIssue{Package: p, Secret: string(secret.Bytes), Passcode: string(passcode.Bytes), notification: notification}, nil
}

// Packages lists packages the caller sent or must review, newest first.
func (s *Store) Packages(ctx context.Context, scope Scope) ([]Package, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	t, err := s.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	rows, err := t.Tx.Query(ctx, `SELECT `+packageColumns+` FROM file_packages WHERE actor_id=$1 OR reviewer_id=$1 OR second_reviewer_id=$1 ORDER BY created_at DESC,package_id LIMIT $2`, t.Actor, packageListLimit)
	if err != nil {
		return nil, err
	}
	out := []Package{}
	for rows.Next() {
		r, err := scanPackage(rows, t.Actor)
		if err != nil {
			rows.Close()
			return nil, err
		}
		out = append(out, r.Package)
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		return nil, err
	}
	for i := range out {
		if out[i].Mail, err = t.packageMail(ctx, out[i].ID); err != nil {
			return nil, err
		}
	}
	return out, t.Tx.Commit(ctx)
}

// packageMail is the package's own email attempt as its sender sees it, or
// nil when freightctl was not asked to email it (or the caller is not the
// sender).
func (t *Transaction) packageMail(ctx context.Context, id string) (*ShareMail, error) {
	m := &ShareMail{}
	err := t.Tx.QueryRow(ctx, `SELECT address,state,outcome FROM file_package_mails WHERE package_id=$1`, id).Scan(&m.Address, &m.State, &m.Outcome)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return m, nil
}

// SettlePackageMail records how the relay answered a package's email:
// "sent" with the relay's 250, or "recalled" (relay_refused,
// relay_unavailable) after the package itself was recalled. An attempt
// settles once.
func (s *Store) SettlePackageMail(ctx context.Context, scope Scope, id, state, outcome string) error {
	if !ValidID(id) || state != "sent" && state != "recalled" {
		return ErrPackageInput
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	t, err := s.Begin(ctx, scope)
	if err != nil {
		return err
	}
	defer t.Tx.Rollback(ctx)
	settled, err := t.Append(ctx, "FilePackageMailSettled", id, map[string]string{"package_id": id, "state": state, "outcome": outcome})
	if err != nil {
		return err
	}
	tag, err := t.Tx.Exec(ctx, `UPDATE file_package_mails SET state=$2,outcome=$3,settled_event_id=$4 WHERE package_id=$1 AND state='sending'`, id, state, outcome, settled)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return ErrPackageNotFound
	}
	return t.Tx.Commit(ctx)
}

// PackageStatus shows one package the caller sent or must review, with its
// members and every retrieval attempt.
func (s *Store) PackageStatus(ctx context.Context, scope Scope, id string) (*Package, error) {
	if !ValidID(id) {
		return nil, ErrPackageNotFound
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	// Members and retrievals are read separately; one snapshot keeps their
	// counts from describing different moments of a finishing download.
	t, err := s.begin(ctx, scope, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	p, err := t.packageDetail(ctx, id)
	if err != nil {
		return nil, err
	}
	if p.Mail, err = t.packageMail(ctx, id); err != nil {
		return nil, err
	}
	return p, t.Tx.Commit(ctx)
}

// DecidePackage records a named approver's decision on the exact manifest
// they reviewed. Approval also needs the approver to be able to read every
// member now, under their own access. Of a two-approver package's
// approvers, the first to approve signs it and it stays pending; the other
// approver's approval opens it. Either may reject it while it is pending.
func (s *Store) DecidePackage(ctx context.Context, scope Scope, key, id string, approve bool, in PackageDecision) (*PackageResult, error) {
	if !ValidID(id) {
		return nil, ErrPackageNotFound
	}
	if len(in.ManifestSHA256) != 64 || strings.Trim(in.ManifestSHA256, "0123456789abcdef") != "" {
		return nil, ErrPackageInput
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	t, err := s.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	if err = t.packageBegin(ctx, key, "read", "inspect", "workflow_approve"); err != nil {
		return nil, err
	}
	operation := "reject"
	if approve {
		operation = "approve"
	}
	meaning := secure.Digest([]byte("package-" + operation + ".v1\x00" + id + "\x00" + in.ManifestSHA256))
	var prior struct {
		ID string `json:"package_id"`
	}
	if replayed, err := t.packageReplay(ctx, key, meaning, &prior); err != nil || replayed {
		if err != nil {
			return nil, err
		}
		p, err := t.packageDetail(ctx, id)
		if err != nil {
			return nil, err
		}
		return &PackageResult{Package: *p, Replayed: true}, t.Tx.Commit(ctx)
	}
	old, err := t.visiblePackage(ctx, id, true)
	if err != nil {
		return nil, err
	}
	if old.Role != "reviewer" {
		return nil, ErrPackageNotFound
	}
	if old.State != "pending" {
		return nil, ErrPackageDecided
	}
	if !secure.EqualDigest(old.ManifestSHA256, in.ManifestSHA256) {
		return nil, ErrPackageManifest
	}
	if approve {
		if old.FirstApproverID == t.Actor {
			return nil, ErrPackageAwaitingOther
		}
		if old.Status == "expired" {
			return nil, ErrShareExpired
		}
		required, err := t.packageApprovers(ctx)
		if err != nil {
			return nil, err
		}
		if required > old.ApprovalsRequired {
			return nil, ErrPackagePolicyChanged
		}
		if ok, err := t.packageReviewerCurrent(ctx, id); err != nil || !ok {
			if err == nil {
				err = ErrPackageReviewer
			}
			return nil, err
		}
		for _, m := range old.Members {
			if err = t.FileAccessible(ctx, m.FileID); err != nil {
				return nil, ErrPackageReviewer
			}
		}
	}
	next := old.Package
	now, err := t.DatabaseTime(ctx)
	if err != nil {
		return nil, err
	}
	decided := now.UTC().Truncate(time.Microsecond)
	next.LastOperation = operation
	switch {
	case !approve:
		next.State, next.DecidedAt = "rejected", &decided
	case old.SecondReviewerID != "" && old.FirstApproverID == "":
		// The first of two approvals signs the package; it stays pending.
		next.FirstApproverID, next.FirstApprovedAt = t.Actor, &decided
	default:
		next.State, next.DecidedAt = "active", &decided
	}
	event, err := t.savePackage(ctx, old, next, 0, "")
	if err != nil {
		return nil, err
	}
	if err = t.packageReceipt(ctx, key, meaning, id, event); err != nil {
		return nil, err
	}
	p, err := t.packageDetail(ctx, id)
	if err != nil {
		return nil, err
	}
	return &PackageResult{Package: *p}, t.Tx.Commit(ctx)
}

// RecallPackage closes a package for good, approved or not. Retrievals
// already streaming stop at their next bounded read.
func (s *Store) RecallPackage(ctx context.Context, scope Scope, key, id string) (*PackageResult, error) {
	if !ValidID(id) {
		return nil, ErrPackageNotFound
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	t, err := s.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	if err = t.packageBegin(ctx, key, "read", "deliver"); err != nil {
		return nil, err
	}
	meaning := secure.Digest([]byte("package-recall.v1\x00" + id))
	var prior struct {
		ID string `json:"package_id"`
	}
	if replayed, err := t.packageReplay(ctx, key, meaning, &prior); err != nil || replayed {
		if err != nil {
			return nil, err
		}
		p, err := t.packageDetail(ctx, id)
		if err != nil {
			return nil, err
		}
		return &PackageResult{Package: *p, Replayed: true}, t.Tx.Commit(ctx)
	}
	old, err := t.visiblePackage(ctx, id, true)
	if err != nil {
		return nil, err
	}
	if old.Role != "sender" {
		return nil, ErrPackageNotFound
	}
	switch old.State {
	case "recalled":
		return nil, ErrShareRecalled
	case "rejected":
		return nil, ErrPackageRejected
	}
	next := old.Package
	next.State, next.LastOperation, next.Failures = "recalled", "recall", 0
	event, err := t.savePackage(ctx, old, next, 0, "")
	if err != nil {
		return nil, err
	}
	if err = t.packageReceipt(ctx, key, meaning, id, event); err != nil {
		return nil, err
	}
	p, err := t.packageDetail(ctx, id)
	if err != nil {
		return nil, err
	}
	return &PackageResult{Package: *p}, t.Tx.Commit(ctx)
}

// PackageScope turns a presented package link into the sender's scope, the
// same way ShareScope does for a share link.
func (s *Store) PackageScope(ctx context.Context, tenant, partner, id, secretDigest string) (Scope, error) {
	if !ValidID(tenant) || !ValidID(partner) || !ValidID(id) || len(secretDigest) != 64 {
		return Scope{}, ErrPackageNotFound
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	scope := Scope{Tenant: tenant, Partner: partner, ShareSecretHash: secretDigest}
	tx, err := s.scopedTransaction(ctx, scope, pgx.TxOptions{AccessMode: pgx.ReadOnly})
	if err != nil {
		return Scope{}, err
	}
	defer tx.Rollback(ctx)
	err = tx.QueryRow(ctx, `SELECT credential_hash,authority_revision,actor_id::text FROM file_packages WHERE package_id=$1 AND secret_hash=$2`, id, secretDigest).Scan(&scope.TokenHash, &scope.AuthorityRevision, &scope.Creator)
	if errors.Is(err, pgx.ErrNoRows) {
		return Scope{}, ErrPackageNotFound
	}
	if err != nil {
		return Scope{}, err
	}
	return scope, tx.Commit(ctx)
}

// PackageContents is what the recipient sees after a correct passcode: this
// package's list, and nothing about any other package, folder or account.
type PackageContents struct {
	Recipient string                  `json:"recipient"`
	ExpiresAt time.Time               `json:"expires_at"`
	Members   []PackageContentsMember `json:"members"`
}

type PackageContentsMember struct {
	Ordinal            int    `json:"ordinal"`
	FileName           string `json:"file_name"`
	FileSize           int64  `json:"file_size"`
	FileSHA256         string `json:"file_sha256"`
	DownloadsRemaining int    `json:"downloads_remaining"`
}

// AdmitPackage checks the passcode inside the caller's transaction (already
// authenticated as the sender through PackageScope). With member 0 it only
// returns the package's contents. With a member it also counts one download
// of that member and returns a 60-second, single-use ticket. A wrong
// passcode is counted and committed here; the caller sees ErrSharePasscode or
// ErrShareLocked and must not commit again.
func (t *Transaction) AdmitPackage(ctx context.Context, id, passcode string, member int) (*PackageContents, *PackageContentsMember, string, error) {
	if t.Scope.ShareSecretHash == "" {
		return nil, nil, "", ErrPackageNotFound
	}
	if member < 0 || member > PackageMaxMembers {
		return nil, nil, "", ErrPackageInput
	}
	if t.Require("read") != nil || t.Require("deliver") != nil {
		return nil, nil, "", ErrShareUnavailable
	}
	old, err := scanPackage(t.Tx.QueryRow(ctx, `SELECT `+packageColumns+` FROM file_packages WHERE package_id=$1 AND secret_hash=$2 AND actor_id=$3 FOR UPDATE`, id, t.Scope.ShareSecretHash, t.Actor), t.Actor)
	if err != nil {
		return nil, nil, "", err
	}
	if err = old.usable(); err != nil && !(member == 0 && errors.Is(err, ErrShareUsedUp)) {
		return nil, nil, "", err
	}
	// A package freightctl was asked to email opens only once the relay took
	// the email; until then not even a passcode is counted.
	if mail, err := t.packageMail(ctx, id); err != nil {
		return nil, nil, "", err
	} else if mail != nil && mail.State != "sent" {
		return nil, nil, "", ErrPackageNotReady
	}
	digest, ok := secure.SharePasscodeDigest(passcode)
	if !ok || !secure.EqualDigest(digest, old.passcode) {
		next := old.Package
		next.Failures++
		next.LastOperation = "fail"
		if next.Failures >= ShareMaxFailures {
			next.State = "locked"
		}
		if _, err = t.savePackage(ctx, old, next, 0, ""); err != nil {
			return nil, nil, "", err
		}
		if err = t.Tx.Commit(ctx); err != nil {
			return nil, nil, "", err
		}
		if next.State == "locked" {
			return nil, nil, "", ErrShareLocked
		}
		return nil, nil, "", ErrSharePasscode
	}
	if ok, err := t.packageReviewerCurrent(ctx, id); err != nil || !ok {
		if err == nil {
			err = ErrShareUnavailable
		}
		return nil, nil, "", err
	}
	members, err := t.packageMembers(ctx, id)
	if err != nil {
		return nil, nil, "", err
	}
	contents := &PackageContents{Recipient: old.Recipient, ExpiresAt: old.ExpiresAt, Members: make([]PackageContentsMember, 0, len(members))}
	var chosen *PackageMember
	for i, m := range members {
		contents.Members = append(contents.Members, PackageContentsMember{Ordinal: m.Ordinal, FileName: m.FileName, FileSize: m.FileSize, FileSHA256: m.FileSHA256, DownloadsRemaining: old.MaxDownloads - m.Downloads})
		if m.Ordinal == member {
			chosen = &members[i]
		}
	}
	if member == 0 {
		return contents, nil, "", nil
	}
	if chosen == nil {
		return nil, nil, "", ErrPackageNotFound
	}
	if chosen.Downloads >= old.MaxDownloads {
		return nil, nil, "", ErrShareUsedUp
	}
	if err = t.FileAccessible(ctx, chosen.FileID); err != nil {
		return nil, nil, "", ErrShareUnavailable
	}
	f, err := t.File(ctx, chosen.FileID)
	if err != nil || f.SHA256 != chosen.FileSHA256 || f.Size != chosen.FileSize {
		return nil, nil, "", ErrShareUnavailable
	}
	next := old.Package
	next.Downloads++
	next.Failures = 0
	next.LastOperation = "retrieve"
	retrieval := secure.NewID()
	event, err := t.savePackage(ctx, old, next, member, retrieval)
	if err != nil {
		return nil, nil, "", err
	}
	if _, err = t.Tx.Exec(ctx, `INSERT INTO file_package_retrievals(tenant_id,partner_id,package_id,member,retrieval_id,ordinal,state,bytes_sent,admitted_event_id,admitted_at) VALUES($1,$2,$3,$4,$5,$6,'admitted',0,$7,clock_timestamp())`,
		t.Scope.Tenant, t.Scope.Partner, id, member, retrieval, chosen.Downloads+1, event); err != nil {
		return nil, nil, "", err
	}
	for i := range contents.Members {
		if contents.Members[i].Ordinal == member {
			contents.Members[i].DownloadsRemaining--
			return contents, &contents.Members[i], retrieval, nil
		}
	}
	return nil, nil, "", ErrPackageNotFound
}

// StartPackageStream spends an admitted retrieval's ticket: once, within 60
// seconds, while the package is still active, unexpired and approved by a
// current approver. It returns the member's file revision ID and name.
func (t *Transaction) StartPackageStream(ctx context.Context, id, retrieval string) (string, string, int64, error) {
	if t.Scope.ShareSecretHash == "" || !ValidID(retrieval) {
		return "", "", 0, ErrShareTicket
	}
	k, err := scanPackage(t.Tx.QueryRow(ctx, `SELECT `+packageColumns+` FROM file_packages WHERE package_id=$1 AND secret_hash=$2 AND actor_id=$3`, id, t.Scope.ShareSecretHash, t.Actor), t.Actor)
	if err != nil {
		return "", "", 0, err
	}
	if k.State != "active" || k.Status == "expired" {
		return "", "", 0, k.usable()
	}
	if ok, err := t.packageReviewerCurrent(ctx, id); err != nil || !ok {
		if err == nil {
			err = ErrShareUnavailable
		}
		return "", "", 0, err
	}
	var fresh bool
	var fileID, name string
	var size int64
	err = t.Tx.QueryRow(ctx, `SELECT r.state='admitted' AND r.admitted_at>clock_timestamp()-$3*interval '1 second',m.file_id::text,m.file_name,m.file_size
		FROM file_package_retrievals r JOIN file_package_members m ON (m.tenant_id,m.partner_id,m.package_id,m.ordinal)=(r.tenant_id,r.partner_id,r.package_id,r.member)
		WHERE r.package_id=$1 AND r.retrieval_id=$2 FOR UPDATE OF r`, id, retrieval, int(ShareTicket/time.Second)).Scan(&fresh, &fileID, &name, &size)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && !fresh {
		return "", "", 0, ErrShareTicket
	}
	if err != nil {
		return "", "", 0, err
	}
	event, err := t.Append(ctx, "FilePackageRetrievalStarted", id, map[string]any{"retrieval_id": retrieval})
	if err != nil {
		return "", "", 0, err
	}
	if _, err = t.Tx.Exec(ctx, `UPDATE file_package_retrievals SET state='started',started_event_id=$3,started_at=clock_timestamp() WHERE package_id=$1 AND retrieval_id=$2`, id, retrieval, event); err != nil {
		return "", "", 0, err
	}
	return fileID, name, size, nil
}

// PackageRetrievalState reports whether a member retrieval is a fresh
// ticket ("admitted") or an interrupted attempt that may resume.
func (t *Transaction) PackageRetrievalState(ctx context.Context, id, retrieval string) (string, error) {
	if !ValidID(retrieval) {
		return "", ErrShareTicket
	}
	var state string
	err := t.Tx.QueryRow(ctx, `SELECT r.state FROM file_package_retrievals r JOIN file_packages k USING(tenant_id,partner_id,package_id) WHERE r.package_id=$1 AND r.retrieval_id=$2 AND k.secret_hash=$3 AND k.actor_id=$4`,
		id, retrieval, t.Scope.ShareSecretHash, t.Actor).Scan(&state)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrShareTicket
	}
	return state, err
}

// ResumePackageStream continues an interrupted member retrieval from
// offset, like picking a book up at the page you stopped on: the same
// retrieval, no passcode and no further download, while the package is
// active, unexpired and still approved by current approvers under the rule
// in force. The offset must be no later than the bytes already sent, the
// retrieval may resume at most ShareMaxResumes times, and its bytes across
// all attempts stay within the member's size plus ShareResumeAllowance.
// Otherwise ErrShareRange. It returns the member's file ID, name and size.
func (t *Transaction) ResumePackageStream(ctx context.Context, id, retrieval string, offset int64) (string, string, int64, error) {
	if t.Scope.ShareSecretHash == "" || !ValidID(retrieval) {
		return "", "", 0, ErrShareTicket
	}
	k, err := scanPackage(t.Tx.QueryRow(ctx, `SELECT `+packageColumns+` FROM file_packages WHERE package_id=$1 AND secret_hash=$2 AND actor_id=$3`, id, t.Scope.ShareSecretHash, t.Actor), t.Actor)
	if err != nil {
		return "", "", 0, err
	}
	if k.State != "active" || k.Status == "expired" {
		return "", "", 0, k.usable()
	}
	if ok, err := t.packageReviewerCurrent(ctx, id); err != nil || !ok {
		if err == nil {
			err = ErrShareUnavailable
		}
		return "", "", 0, err
	}
	var state, fileID, name string
	var sent, total, size int64
	var resumes int
	err = t.Tx.QueryRow(ctx, `SELECT r.state,r.bytes_sent,r.bytes_total,r.resumes,m.file_id::text,m.file_name,m.file_size
		FROM file_package_retrievals r JOIN file_package_members m ON (m.tenant_id,m.partner_id,m.package_id,m.ordinal)=(r.tenant_id,r.partner_id,r.package_id,r.member)
		WHERE r.package_id=$1 AND r.retrieval_id=$2 FOR UPDATE OF r`, id, retrieval).Scan(&state, &sent, &total, &resumes, &fileID, &name, &size)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && state != "interrupted" {
		return "", "", 0, ErrShareTicket
	}
	if err != nil {
		return "", "", 0, err
	}
	if resumes >= ShareMaxResumes || offset < 0 || offset > sent || offset >= size || total+(size-offset) > size+ShareResumeAllowance(size) {
		return "", "", 0, ErrShareRange
	}
	event, err := t.Append(ctx, "FilePackageRetrievalResumed", id, map[string]any{"retrieval_id": retrieval, "offset": offset})
	if err != nil {
		return "", "", 0, err
	}
	if _, err = t.Tx.Exec(ctx, `UPDATE file_package_retrievals SET state='started',started_event_id=$3,started_at=clock_timestamp(),resumes=resumes+1,resume_offset=$4,finished_event_id=NULL,finished_at=NULL
		WHERE package_id=$1 AND retrieval_id=$2`, id, retrieval, event, offset); err != nil {
		return "", "", 0, err
	}
	return fileID, name, size, nil
}

// PackageReadable is checked before each bounded read of a package
// retrieval: the package must still be active, unexpired and approved by a
// current approver, and this retrieval still open.
func (t *Transaction) PackageReadable(ctx context.Context, id, retrieval string) error {
	var state, rstate string
	var live, approver bool
	err := t.Tx.QueryRow(ctx, `SELECT k.state,r.state,k.expires_at>clock_timestamp(),freightctl_file_package_reviewer_current(k)
		FROM file_packages k JOIN file_package_retrievals r USING(tenant_id,partner_id,package_id) WHERE k.package_id=$1 AND r.retrieval_id=$2 AND k.actor_id=$3 AND k.secret_hash=$4`,
		id, retrieval, t.Actor, t.Scope.ShareSecretHash).Scan(&state, &rstate, &live, &approver)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrPackageNotFound
	}
	if err != nil {
		return err
	}
	switch {
	case state == "recalled":
		return ErrShareRecalled
	case state != "active":
		return ErrShareLocked
	case !live:
		return ErrShareExpired
	case !approver || rstate != "started":
		return ErrShareUnavailable
	}
	return nil
}

// FinishPackageRetrieval records how a member download attempt ended,
// given the bytes it wrote from where it began: completed once every byte
// of the member has been written to a connection, otherwise interrupted
// with the length sent so far, which a later attempt may resume from.
func (s *Store) FinishPackageRetrieval(ctx context.Context, scope Scope, id, retrieval string, written, size int64) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	t, err := s.Begin(ctx, scope)
	if err != nil {
		return err
	}
	defer t.Tx.Rollback(ctx)
	var offset, before, total int64
	err = t.Tx.QueryRow(ctx, `SELECT resume_offset,bytes_sent,bytes_total FROM file_package_retrievals WHERE package_id=$1 AND retrieval_id=$2 AND state='started' FOR UPDATE`, id, retrieval).Scan(&offset, &before, &total)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrShareUnavailable
	}
	if err != nil {
		return err
	}
	if written < 0 || offset+written > size {
		return ErrPackageInput
	}
	sent := max(before, offset+written)
	state := "interrupted"
	if sent == size {
		state = "completed"
	}
	event, err := t.Append(ctx, "FilePackageRetrievalFinished", id, map[string]any{"retrieval_id": retrieval, "state": state, "bytes_sent": sent, "bytes_total": total + written})
	if err != nil {
		return err
	}
	tag, err := t.Tx.Exec(ctx, `UPDATE file_package_retrievals SET state=$3,bytes_sent=$4,bytes_total=$5,finished_event_id=$6,finished_at=clock_timestamp() WHERE package_id=$1 AND retrieval_id=$2 AND state='started'`,
		id, retrieval, state, sent, total+written, event)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return ErrShareUnavailable
	}
	return t.Tx.Commit(ctx)
}

package store

import (
	"context"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"time"
	"unicode"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/jackc/pgx/v5"
)

// Share links (089_file_shares.sql). A link lends its creator's read
// authority over one exact file revision to someone without an account. The
// creator needs read and deliver: a link sends a file out, like any outbound
// delivery. Every retrieval re-authenticates the creator's own current
// credential, so rotating or revoking it, or changing its authority, ends
// every link it made.

var (
	ErrShareInput       = errors.New("invalid share command")
	ErrShareNotFound    = errors.New("no share link matches")
	ErrShareUnavailable = errors.New("this share link no longer has its creator's authority")
	ErrShareNotReady    = errors.New("this share link's email is not confirmed sent yet")
	ErrShareExpired     = errors.New("this share link has expired")
	ErrShareUsedUp      = errors.New("this share link has no downloads left")
	ErrShareRecalled    = errors.New("this share link was recalled")
	ErrShareLocked      = errors.New("this share link is locked after five wrong passcodes")
	ErrSharePasscode    = errors.New("share passcode not accepted")
	ErrShareLimit       = errors.New("too many open share links")
	ErrShareTicket      = errors.New("this download ticket expired or was already used")
	// ErrShareRange: an interrupted download cannot continue from that byte.
	ErrShareRange = errors.New("this download cannot resume from that byte: resume from no later than the bytes already received, or enter the passcode again for a new download")
)

const (
	ShareMinLifetime   = 5 * time.Minute
	ShareMaxLifetime   = 30 * 24 * time.Hour
	ShareMaxDownloads  = 20
	ShareMaxFailures   = 5
	ShareMaxOpen       = 200
	shareListLimit     = 100
	shareRecipientMax  = 200
	shareRetrievalsMax = ShareMaxDownloads
	// ShareTicket is how long an admitted retrieval waits for its bytes to
	// be requested; 089_file_shares.sql enforces the same 60 seconds.
	ShareTicket = 60 * time.Second
	// ShareMaxResumes bounds how often one interrupted retrieval continues.
	ShareMaxResumes = 8
)

type ShareInput struct {
	FileID           string `json:"file_id"`
	FileName         string `json:"file_name"`
	Recipient        string `json:"recipient"`
	ExpiresInSeconds int64  `json:"expires_in_seconds"`
	MaxDownloads     int    `json:"max_downloads"`
	// MailTo asks freightctl to email the link to this address itself
	// (CreateMailedShare). The passcode never goes in that email.
	MailTo string `json:"mail_to,omitempty"`
}

// ShareMail is freightctl's own email of a link: to whom, and whether the
// relay took it ("sent"), it is not confirmed yet ("sending"), or it failed
// and the link was recalled ("recalled", with the outcome). A link whose
// email is not "sent" cannot be retrieved.
type ShareMail struct {
	Address string `json:"address"`
	State   string `json:"state"`
	Outcome string `json:"outcome,omitempty"`
}

// mailAddressPattern is a plain dot-atom address with a lower-case domain,
// the only form freightctl writes into a mail header.
var mailAddressPattern = regexp.MustCompile(`^[A-Za-z0-9!#$%&'*+/=?^_{|}~-]+(\.[A-Za-z0-9!#$%&'*+/=?^_{|}~-]+)*@[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)

// ValidMailAddress reports whether v is an address freightctl may email a
// link to: a plain dot-atom address, at most 200 bytes, lower-case domain.
func ValidMailAddress(v string) bool {
	return len(v) >= 3 && len(v) <= 200 && mailAddressPattern.MatchString(v)
}

// MailDomain is the domain part of a valid address.
func MailDomain(v string) string { return v[strings.LastIndexByte(v, '@')+1:] }

type ShareRetrieval struct {
	ID        string `json:"id"`
	Ordinal   int    `json:"ordinal"`
	State     string `json:"state"`
	BytesSent int64  `json:"bytes_sent"`
	// Resumes counts how often an interrupted attempt continued; BytesTotal
	// is every byte streamed by every attempt (bytes resent after a break
	// are counted again). Both are omitted for a retrieval never resumed.
	Resumes    int        `json:"resumes,omitempty"`
	BytesTotal int64      `json:"bytes_total,omitempty"`
	AdmittedAt time.Time  `json:"admitted_at"`
	StartedAt  *time.Time `json:"started_at,omitempty"`
	FinishedAt *time.Time `json:"finished_at,omitempty"`
}

// Share is the creator's view. Status is derived: available, expired,
// used_up, locked or recalled. Delivery (the link was issued) and retrieval
// (bytes were sent) are separate facts: Retrievals lists every attempt.
type Share struct {
	ID            string           `json:"id"`
	FileID        string           `json:"file_id"`
	FileSHA256    string           `json:"file_sha256"`
	FileSize      int64            `json:"file_size"`
	FileName      string           `json:"file_name"`
	Recipient     string           `json:"recipient"`
	MaxDownloads  int              `json:"max_downloads"`
	Downloads     int              `json:"downloads"`
	Failures      int              `json:"passcode_failures"`
	CreatedAt     time.Time        `json:"created_at"`
	ExpiresAt     time.Time        `json:"expires_at"`
	State         string           `json:"state"`
	Status        string           `json:"status"`
	Revision      int64            `json:"revision"`
	LastOperation string           `json:"last_operation"`
	Completed     int              `json:"completed_retrievals"`
	Retrievals    []ShareRetrieval `json:"retrievals,omitempty"`
	Mail          *ShareMail       `json:"mail,omitempty"`
}

// ShareIssue is shown once. The link secret and passcode are not stored and
// cannot be shown again; a replay returns the share without them.
type ShareIssue struct {
	Share    Share  `json:"share"`
	Secret   string `json:"link_secret,omitempty"`
	Passcode string `json:"passcode,omitempty"`
	Replayed bool   `json:"replayed"`
	// notification is the Message-ID a mailed link's email must carry.
	notification string
}

// MailNotification is the Message-ID recorded for a freshly mailed link, or
// "" for a link freightctl was not asked to email (and for a replay).
func (i *ShareIssue) MailNotification() string { return i.notification }

type ShareResult struct {
	Share    Share `json:"share"`
	Replayed bool  `json:"replayed"`
}

const shareColumns = `share_id::text,file_id::text,file_sha256,file_size,file_name,recipient,max_downloads,downloads,failures,created_at,expires_at,state,revision,operation,changed_event_id::text,passcode_hash,
 (SELECT count(*) FROM file_share_retrievals r WHERE (r.tenant_id,r.partner_id,r.share_id)=(file_shares.tenant_id,file_shares.partner_id,file_shares.share_id) AND r.state='completed'),clock_timestamp()`

type shareRow struct {
	Share
	event, passcode string
	now             time.Time
}

func scanShare(row pgx.Row) (*shareRow, error) {
	r := &shareRow{}
	err := row.Scan(&r.ID, &r.FileID, &r.FileSHA256, &r.FileSize, &r.FileName, &r.Recipient, &r.MaxDownloads, &r.Downloads, &r.Failures, &r.CreatedAt, &r.ExpiresAt, &r.State, &r.Revision, &r.LastOperation, &r.event, &r.passcode, &r.Completed, &r.now)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrShareNotFound
	}
	if err != nil {
		return nil, err
	}
	r.CreatedAt, r.ExpiresAt = r.CreatedAt.UTC(), r.ExpiresAt.UTC()
	r.Status = r.State
	if r.State == "active" {
		switch {
		case !r.now.Before(r.ExpiresAt):
			r.Status = "expired"
		case r.Downloads >= r.MaxDownloads:
			r.Status = "used_up"
		default:
			r.Status = "available"
		}
	}
	return r, nil
}

func (t *Transaction) shareRow(ctx context.Context, id string, lock bool) (*shareRow, error) {
	q := `SELECT ` + shareColumns + ` FROM file_shares WHERE share_id=$1`
	if lock {
		q += ` FOR UPDATE`
	}
	return scanShare(t.Tx.QueryRow(ctx, q, id))
}

func (t *Transaction) shareRetrievals(ctx context.Context, id string) ([]ShareRetrieval, error) {
	rows, err := t.Tx.Query(ctx, `SELECT retrieval_id::text,ordinal,state,bytes_sent,resumes,bytes_total,admitted_at,started_at,finished_at FROM file_share_retrievals WHERE share_id=$1 ORDER BY ordinal LIMIT $2`, id, shareRetrievalsMax)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ShareRetrieval{}
	for rows.Next() {
		var r ShareRetrieval
		if err = rows.Scan(&r.ID, &r.Ordinal, &r.State, &r.BytesSent, &r.Resumes, &r.BytesTotal, &r.AdmittedAt, &r.StartedAt, &r.FinishedAt); err != nil {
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

// saveShare appends the exact FileShareChanged event the database guard
// compares with the row, then updates the row.
func (t *Transaction) saveShare(ctx context.Context, old *shareRow, next Share, retrieval string) (string, error) {
	next.Revision = old.Revision + 1
	event, err := t.Append(ctx, "FileShareChanged", old.ID, sharePayload(next, retrieval))
	if err != nil {
		return "", err
	}
	_, err = t.Tx.Exec(ctx, `UPDATE file_shares SET downloads=$2,failures=$3,state=$4,operation=$5,revision=$6,changed_event_id=$7 WHERE share_id=$1`,
		old.ID, next.Downloads, next.Failures, next.State, next.LastOperation, next.Revision, event)
	return event, err
}

func sharePayload(s Share, retrieval string) map[string]any {
	var r any
	if retrieval != "" {
		r = retrieval
	}
	return map[string]any{"share_id": s.ID, "file_id": s.FileID, "file_sha256": s.FileSHA256, "file_name": s.FileName, "recipient": s.Recipient,
		"max_downloads": s.MaxDownloads, "downloads": s.Downloads, "failures": s.Failures, "expires_at": s.ExpiresAt,
		"state": s.State, "operation": s.LastOperation, "revision": s.Revision, "retrieval_id": r}
}

// ValidShareFileName is the name the recipient's download is saved as: one
// path segment, no control characters.
func ValidShareFileName(s string) bool {
	if s == "" || s == "." || s == ".." || len([]rune(s)) > 255 || strings.ContainsAny(s, "/\\") {
		return false
	}
	return strings.IndexFunc(s, unicode.IsControl) < 0
}

func validRecipient(s string) bool {
	if s == "" || len([]rune(s)) > shareRecipientMax || strings.TrimSpace(s) != s {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

func (t *Transaction) shareBegin(ctx context.Context, key string) error {
	if !ValidBrowserOperationKey(key) {
		return ErrShareInput
	}
	if err := t.Require("read"); err != nil {
		return err
	}
	if err := t.Require("deliver"); err != nil {
		return err
	}
	_, err := t.Tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, t.Scope.Tenant+":"+t.Scope.Partner+":"+t.Actor+":shares")
	return err
}

func (t *Transaction) shareReplay(ctx context.Context, key, meaning string, out any) (bool, error) {
	var prior string
	var result []byte
	err := t.Tx.QueryRow(ctx, `SELECT request_hash,result FROM file_share_commands WHERE actor_id=$1 AND request_key=$2`, t.Actor, key).Scan(&prior, &result)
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

func (t *Transaction) shareReceipt(ctx context.Context, key, meaning, share, event string, result any) error {
	b, err := json.Marshal(result)
	if err != nil {
		return err
	}
	_, err = t.Tx.Exec(ctx, `INSERT INTO file_share_commands(tenant_id,partner_id,actor_id,request_key,request_hash,share_id,event_id,result) VALUES($1,$2,$3,$4,$5,$6,$7,$8)`,
		t.Scope.Tenant, t.Scope.Partner, t.Actor, key, meaning, share, event, b)
	return err
}

// CreateShare issues a link for one file revision the caller can read now.
// The link secret and passcode are returned once and never stored.
func (s *Store) CreateShare(ctx context.Context, scope Scope, key string, in ShareInput) (*ShareIssue, error) {
	if in.MailTo != "" {
		return nil, ErrShareInput
	}
	return s.createShare(ctx, scope, key, in, "")
}

// CreateMailedShare issues a link that freightctl will email to in.MailTo:
// the share and its "sending" mail attempt (with its FileShareMailStarted
// event) commit together, and the link cannot be retrieved until
// SettleShareMail records the relay's acceptance. domain names the mail
// system in the attempt's Message-ID.
func (s *Store) CreateMailedShare(ctx context.Context, scope Scope, key string, in ShareInput, domain string) (*ShareIssue, error) {
	if !ValidMailAddress(in.MailTo) || !ValidMailAddress("links@"+domain) {
		return nil, ErrShareInput
	}
	return s.createShare(ctx, scope, key, in, domain)
}

func (s *Store) createShare(ctx context.Context, scope Scope, key string, in ShareInput, domain string) (*ShareIssue, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if !ValidID(in.FileID) || !ValidShareFileName(in.FileName) || !validRecipient(in.Recipient) || in.MaxDownloads < 1 || in.MaxDownloads > ShareMaxDownloads ||
		in.ExpiresInSeconds < int64(ShareMinLifetime/time.Second) || in.ExpiresInSeconds > int64(ShareMaxLifetime/time.Second) {
		return nil, ErrShareInput
	}
	t, err := s.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	if err = t.shareBegin(ctx, key); err != nil {
		return nil, err
	}
	b, _ := json.Marshal(in)
	meaning := secure.Digest(append([]byte("share-create.v1\x00"), b...))
	var prior ShareResult
	if replayed, err := t.shareReplay(ctx, key, meaning, &prior); err != nil || replayed {
		if err != nil {
			return nil, err
		}
		r, err := t.shareRow(ctx, prior.Share.ID, false)
		if err != nil {
			return nil, err
		}
		if r.Mail, err = t.shareMail(ctx, r.ID); err != nil {
			return nil, err
		}
		return &ShareIssue{Share: r.Share, Replayed: true}, t.Tx.Commit(ctx)
	}
	if err = t.FileAccessible(ctx, in.FileID); err != nil {
		return nil, err
	}
	f, err := t.File(ctx, in.FileID)
	if err != nil {
		return nil, err
	}
	var open int
	if err = t.Tx.QueryRow(ctx, `SELECT count(*) FROM file_shares WHERE actor_id=$1 AND state<>'recalled' AND expires_at>clock_timestamp()`, t.Actor).Scan(&open); err != nil {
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
	sh := Share{ID: secure.NewID(), FileID: f.ID, FileSHA256: f.SHA256, FileSize: f.Size, FileName: in.FileName, Recipient: in.Recipient, MaxDownloads: in.MaxDownloads,
		CreatedAt: now, ExpiresAt: now.Add(time.Duration(in.ExpiresInSeconds) * time.Second), State: "active", Status: "available", Revision: 1, LastOperation: "issue"}
	event, err := t.Append(ctx, "FileShareChanged", sh.ID, sharePayload(sh, ""))
	if err != nil {
		return nil, err
	}
	if _, err = t.Tx.Exec(ctx, `INSERT INTO file_shares(tenant_id,partner_id,share_id,actor_id,credential_hash,namespace_root,authority_revision,file_id,file_sha256,file_size,file_name,recipient,secret_hash,passcode_hash,max_downloads,downloads,failures,created_at,expires_at,state,operation,revision,changed_event_id)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$18,$11,$12,$13,$14,0,0,$15,$16,'active','issue',1,$17)`,
		t.Scope.Tenant, t.Scope.Partner, sh.ID, t.Actor, credential, root, t.AuthorityRevision, sh.FileID, sh.FileSHA256, sh.FileSize, sh.Recipient, secretDigest, passcodeDigest, sh.MaxDownloads, sh.CreatedAt, sh.ExpiresAt, event, sh.FileName); err != nil {
		return nil, err
	}
	if err = t.shareReceipt(ctx, key, meaning, sh.ID, event, ShareResult{Share: sh}); err != nil {
		return nil, err
	}
	if in.MailTo != "" {
		notification := "<" + secure.NewID() + "@" + domain + ">"
		started, err := t.Append(ctx, "FileShareMailStarted", sh.ID, map[string]string{"share_id": sh.ID, "address": in.MailTo, "notification_id": notification})
		if err != nil {
			return nil, err
		}
		if _, err = t.Tx.Exec(ctx, `INSERT INTO file_share_mails(tenant_id,partner_id,share_id,actor_id,address,notification_id,state,outcome,started_event_id)
			VALUES($1,$2,$3,$4,$5,$6,'sending','',$7)`, t.Scope.Tenant, t.Scope.Partner, sh.ID, t.Actor, in.MailTo, notification, started); err != nil {
			return nil, err
		}
		sh.Mail = &ShareMail{Address: in.MailTo, State: "sending"}
		if err = t.Tx.Commit(ctx); err != nil {
			return nil, err
		}
		return &ShareIssue{Share: sh, Secret: string(secret.Bytes), Passcode: string(passcode.Bytes), notification: notification}, nil
	}
	if err = t.Tx.Commit(ctx); err != nil {
		return nil, err
	}
	return &ShareIssue{Share: sh, Secret: string(secret.Bytes), Passcode: string(passcode.Bytes)}, nil
}

// Shares lists the caller's own links, newest first.
func (s *Store) Shares(ctx context.Context, scope Scope) ([]Share, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	t, err := s.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	rows, err := t.Tx.Query(ctx, `SELECT `+shareColumns+` FROM file_shares WHERE actor_id=$1 ORDER BY created_at DESC,share_id LIMIT $2`, t.Actor, shareListLimit)
	if err != nil {
		return nil, err
	}
	out := []Share{}
	for rows.Next() {
		r, err := scanShare(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		out = append(out, r.Share)
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		return nil, err
	}
	for i := range out {
		if out[i].Mail, err = t.shareMail(ctx, out[i].ID); err != nil {
			return nil, err
		}
	}
	return out, t.Tx.Commit(ctx)
}

// shareMail is the link's own email attempt, or nil when freightctl was not
// asked to email it.
func (t *Transaction) shareMail(ctx context.Context, id string) (*ShareMail, error) {
	m := &ShareMail{}
	err := t.Tx.QueryRow(ctx, `SELECT address,state,outcome FROM file_share_mails WHERE share_id=$1`, id).Scan(&m.Address, &m.State, &m.Outcome)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return m, nil
}

// SettleShareMail records how the relay answered a link's email: "sent"
// with the relay's 250 reply, or "recalled" (relay_refused,
// relay_unavailable or relay_ambiguous) after the link itself was
// recalled. An attempt settles once.
func (s *Store) SettleShareMail(ctx context.Context, scope Scope, id, state, outcome string) error {
	if !ValidID(id) || state != "sent" && state != "recalled" {
		return ErrShareInput
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	t, err := s.Begin(ctx, scope)
	if err != nil {
		return err
	}
	defer t.Tx.Rollback(ctx)
	settled, err := t.Append(ctx, "FileShareMailSettled", id, map[string]string{"share_id": id, "state": state, "outcome": outcome})
	if err != nil {
		return err
	}
	tag, err := t.Tx.Exec(ctx, `UPDATE file_share_mails SET state=$2,outcome=$3,settled_event_id=$4 WHERE share_id=$1 AND state='sending'`, id, state, outcome, settled)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return ErrShareNotFound
	}
	return t.Tx.Commit(ctx)
}

// ShareStatus shows one of the caller's links with every retrieval attempt.
func (s *Store) ShareStatus(ctx context.Context, scope Scope, id string) (*Share, error) {
	if !ValidID(id) {
		return nil, ErrShareNotFound
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	// The completed count and retrieval list must describe the same moment.
	t, err := s.begin(ctx, scope, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	r, err := t.ownShare(ctx, id, false)
	if err != nil {
		return nil, err
	}
	if r.Retrievals, err = t.shareRetrievals(ctx, id); err != nil {
		return nil, err
	}
	if r.Mail, err = t.shareMail(ctx, id); err != nil {
		return nil, err
	}
	return &r.Share, t.Tx.Commit(ctx)
}

func (t *Transaction) ownShare(ctx context.Context, id string, lock bool) (*shareRow, error) {
	q := `SELECT ` + shareColumns + ` FROM file_shares WHERE share_id=$1 AND actor_id=$2`
	if lock {
		q += ` FOR UPDATE`
	}
	return scanShare(t.Tx.QueryRow(ctx, q, id, t.Actor))
}

// RecallShare ends a link for good. Retrievals already streaming stop at
// their next bounded read.
func (s *Store) RecallShare(ctx context.Context, scope Scope, key, id string) (*ShareResult, error) {
	if !ValidID(id) {
		return nil, ErrShareNotFound
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	t, err := s.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	if err = t.shareBegin(ctx, key); err != nil {
		return nil, err
	}
	meaning := secure.Digest([]byte("share-recall.v1\x00" + id))
	var prior ShareResult
	if replayed, err := t.shareReplay(ctx, key, meaning, &prior); err != nil || replayed {
		if err != nil {
			return nil, err
		}
		r, err := t.ownShare(ctx, id, false)
		if err != nil {
			return nil, err
		}
		return &ShareResult{Share: r.Share, Replayed: true}, t.Tx.Commit(ctx)
	}
	old, err := t.ownShare(ctx, id, true)
	if err != nil {
		return nil, err
	}
	if old.State == "recalled" {
		return nil, ErrShareRecalled
	}
	next := old.Share
	next.State, next.Status, next.LastOperation, next.Failures = "recalled", "recalled", "recall", 0
	event, err := t.saveShare(ctx, old, next, "")
	if err != nil {
		return nil, err
	}
	next.Revision = old.Revision + 1
	if err = t.shareReceipt(ctx, key, meaning, id, event, ShareResult{Share: next}); err != nil {
		return nil, err
	}
	return &ShareResult{Share: next}, t.Tx.Commit(ctx)
}

// ShareScope turns a presented link into the creator's scope: the share's
// recorded credential digest and authority revision. Begin then proves that
// the creator still has that authority, and either still that credential or
// signed in recently enough for the partner's link rule (link_grace.go), or
// the link does not work.
func (s *Store) ShareScope(ctx context.Context, tenant, partner, id, secretDigest string) (Scope, error) {
	if !ValidID(tenant) || !ValidID(partner) || !ValidID(id) || len(secretDigest) != 64 {
		return Scope{}, ErrShareNotFound
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	scope := Scope{Tenant: tenant, Partner: partner, ShareSecretHash: secretDigest}
	tx, err := s.scopedTransaction(ctx, scope, pgx.TxOptions{AccessMode: pgx.ReadOnly})
	if err != nil {
		return Scope{}, err
	}
	defer tx.Rollback(ctx)
	err = tx.QueryRow(ctx, `SELECT credential_hash,authority_revision,actor_id::text FROM file_shares WHERE share_id=$1 AND secret_hash=$2`, id, secretDigest).Scan(&scope.TokenHash, &scope.AuthorityRevision, &scope.Creator)
	if errors.Is(err, pgx.ErrNoRows) {
		return Scope{}, ErrShareNotFound
	}
	if err != nil {
		return Scope{}, err
	}
	return scope, tx.Commit(ctx)
}

// AdmitShareRetrieval checks the passcode and counts one download inside the
// caller's transaction (already authenticated as the creator through
// ShareScope). The returned retrieval is a 60-second, single-use ticket for
// the bytes. A wrong passcode is counted and committed here; the caller sees
// ErrSharePasscode or ErrShareLocked and must not commit again.
func (t *Transaction) AdmitShareRetrieval(ctx context.Context, id, passcode string) (*Share, string, error) {
	if t.Scope.ShareSecretHash == "" {
		return nil, "", ErrShareNotFound
	}
	if t.Require("read") != nil || t.Require("deliver") != nil {
		return nil, "", ErrShareUnavailable
	}
	old, err := scanShare(t.Tx.QueryRow(ctx, `SELECT `+shareColumns+` FROM file_shares WHERE share_id=$1 AND secret_hash=$2 AND actor_id=$3 FOR UPDATE`, id, t.Scope.ShareSecretHash, t.Actor))
	if err != nil {
		return nil, "", err
	}
	if err = old.usable(); err != nil {
		return nil, "", err
	}
	// A link freightctl was asked to email opens only once the relay took
	// the email; until then nothing is counted, not even a passcode.
	if mail, err := t.shareMail(ctx, id); err != nil {
		return nil, "", err
	} else if mail != nil && mail.State != "sent" {
		return nil, "", ErrShareNotReady
	}
	digest, ok := secure.SharePasscodeDigest(passcode)
	if !ok || !secure.EqualDigest(digest, old.passcode) {
		next := old.Share
		next.Failures++
		next.LastOperation = "fail"
		if next.Failures >= ShareMaxFailures {
			next.State = "locked"
		}
		if _, err = t.saveShare(ctx, old, next, ""); err != nil {
			return nil, "", err
		}
		if err = t.Tx.Commit(ctx); err != nil {
			return nil, "", err
		}
		if next.State == "locked" {
			return nil, "", ErrShareLocked
		}
		return nil, "", ErrSharePasscode
	}
	if err = t.FileAccessible(ctx, old.FileID); err != nil {
		return nil, "", ErrShareUnavailable
	}
	f, err := t.File(ctx, old.FileID)
	if err != nil || f.SHA256 != old.FileSHA256 || f.Size != old.FileSize {
		return nil, "", ErrShareUnavailable
	}
	next := old.Share
	next.Downloads++
	next.Failures = 0
	next.LastOperation = "retrieve"
	retrieval := secure.NewID()
	event, err := t.saveShare(ctx, old, next, retrieval)
	if err != nil {
		return nil, "", err
	}
	if _, err = t.Tx.Exec(ctx, `INSERT INTO file_share_retrievals(tenant_id,partner_id,share_id,retrieval_id,ordinal,state,bytes_sent,admitted_event_id,admitted_at) VALUES($1,$2,$3,$4,$5,'admitted',0,$6,clock_timestamp())`,
		t.Scope.Tenant, t.Scope.Partner, id, retrieval, next.Downloads, event); err != nil {
		return nil, "", err
	}
	next.Revision = old.Revision + 1
	return &next, retrieval, nil
}

// StartShareStream spends an admitted retrieval's ticket: once, within 60
// seconds, while the link is still active and unexpired.
func (t *Transaction) StartShareStream(ctx context.Context, id, retrieval string) error {
	if t.Scope.ShareSecretHash == "" || !ValidID(retrieval) {
		return ErrShareTicket
	}
	share, err := scanShare(t.Tx.QueryRow(ctx, `SELECT `+shareColumns+` FROM file_shares WHERE share_id=$1 AND secret_hash=$2 AND actor_id=$3`, id, t.Scope.ShareSecretHash, t.Actor))
	if err != nil {
		return err
	}
	if share.State != "active" || share.Status == "expired" {
		return share.usable()
	}
	var fresh bool
	err = t.Tx.QueryRow(ctx, `SELECT state='admitted' AND admitted_at>clock_timestamp()-$3*interval '1 second' FROM file_share_retrievals WHERE share_id=$1 AND retrieval_id=$2 FOR UPDATE`, id, retrieval, int(ShareTicket/time.Second)).Scan(&fresh)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && !fresh {
		return ErrShareTicket
	}
	if err != nil {
		return err
	}
	event, err := t.Append(ctx, "FileShareRetrievalStarted", id, map[string]any{"retrieval_id": retrieval})
	if err != nil {
		return err
	}
	_, err = t.Tx.Exec(ctx, `UPDATE file_share_retrievals SET state='started',started_event_id=$3,started_at=clock_timestamp() WHERE share_id=$1 AND retrieval_id=$2`, id, retrieval, event)
	return err
}

// ShareResumeAllowance is how many bytes beyond the file's size one
// retrieval may stream across its attempts: half the file, at most 256 MiB.
// It covers what was still in flight (socket buffers) when a connection
// broke, and is always less than a second copy, so one retrieval can never
// become a stream of copies (migration 181 enforces the same bound).
func ShareResumeAllowance(size int64) int64 { return min(256<<20, size/2) }

// ResumeShareStream continues an interrupted retrieval from offset, like
// picking a book up at the page you stopped on rather than borrowing it
// again: the same retrieval, no passcode and no further download, while
// the link is active and unexpired. The offset must be no later than the
// bytes already sent, the retrieval may resume at most ShareMaxResumes
// times, and its bytes across all attempts stay within the file's size plus
// ShareResumeAllowance. Otherwise ErrShareRange.
func (t *Transaction) ResumeShareStream(ctx context.Context, id, retrieval string, offset int64) error {
	if t.Scope.ShareSecretHash == "" || !ValidID(retrieval) {
		return ErrShareTicket
	}
	share, err := scanShare(t.Tx.QueryRow(ctx, `SELECT `+shareColumns+` FROM file_shares WHERE share_id=$1 AND secret_hash=$2 AND actor_id=$3`, id, t.Scope.ShareSecretHash, t.Actor))
	if err != nil {
		return err
	}
	if share.State != "active" || share.Status == "expired" {
		return share.usable()
	}
	var state string
	var sent, total int64
	var resumes int
	err = t.Tx.QueryRow(ctx, `SELECT state,bytes_sent,bytes_total,resumes FROM file_share_retrievals WHERE share_id=$1 AND retrieval_id=$2 FOR UPDATE`, id, retrieval).Scan(&state, &sent, &total, &resumes)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && state != "interrupted" {
		return ErrShareTicket
	}
	if err != nil {
		return err
	}
	if resumes >= ShareMaxResumes || offset < 0 || offset > sent || offset >= share.FileSize || total+(share.FileSize-offset) > share.FileSize+ShareResumeAllowance(share.FileSize) {
		return ErrShareRange
	}
	event, err := t.Append(ctx, "FileShareRetrievalResumed", id, map[string]any{"retrieval_id": retrieval, "offset": offset})
	if err != nil {
		return err
	}
	_, err = t.Tx.Exec(ctx, `UPDATE file_share_retrievals SET state='started',started_event_id=$3,started_at=clock_timestamp(),resumes=resumes+1,resume_offset=$4,finished_event_id=NULL,finished_at=NULL WHERE share_id=$1 AND retrieval_id=$2`,
		id, retrieval, event, offset)
	return err
}

// ShareRetrievalState reports whether a retrieval is a fresh ticket
// ("admitted") or an interrupted attempt that may resume.
func (t *Transaction) ShareRetrievalState(ctx context.Context, id, retrieval string) (string, error) {
	if !ValidID(retrieval) {
		return "", ErrShareTicket
	}
	var state string
	err := t.Tx.QueryRow(ctx, `SELECT r.state FROM file_share_retrievals r JOIN file_shares s USING(tenant_id,partner_id,share_id) WHERE r.share_id=$1 AND r.retrieval_id=$2 AND s.secret_hash=$3 AND s.actor_id=$4`,
		id, retrieval, t.Scope.ShareSecretHash, t.Actor).Scan(&state)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrShareTicket
	}
	return state, err
}

func (r *shareRow) usable() error {
	switch r.Status {
	case "available":
		return nil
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

// ShareReadable is checked before each bounded read of a retrieval: the link
// must still be active and unexpired, and this retrieval still open.
func (t *Transaction) ShareReadable(ctx context.Context, id, retrieval string) error {
	var state, rstate string
	var live bool
	err := t.Tx.QueryRow(ctx, `SELECT s.state,r.state,s.expires_at>clock_timestamp() FROM file_shares s JOIN file_share_retrievals r USING(tenant_id,partner_id,share_id) WHERE s.share_id=$1 AND r.retrieval_id=$2 AND s.actor_id=$3 AND s.secret_hash=$4`,
		id, retrieval, t.Actor, t.Scope.ShareSecretHash).Scan(&state, &rstate, &live)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrShareNotFound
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
	case rstate != "started":
		return ErrShareUnavailable
	}
	return nil
}

// FinishShareRetrieval records how an attempt ended, given the bytes it
// wrote from where it began: completed once every byte of the file has been
// written to a connection, otherwise interrupted with the length sent so
// far. "Completed" means freightctl sent it all, not that the recipient
// kept it.
func (s *Store) FinishShareRetrieval(ctx context.Context, scope Scope, id, retrieval string, written int64, size int64) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	// Recording the outcome needs the creator's credential to still be
	// current, but not the link to still be open: a recall mid-stream is
	// recorded as an interruption.
	t, err := s.Begin(ctx, scope)
	if err != nil {
		return err
	}
	defer t.Tx.Rollback(ctx)
	var offset, before, total int64
	err = t.Tx.QueryRow(ctx, `SELECT resume_offset,bytes_sent,bytes_total FROM file_share_retrievals WHERE share_id=$1 AND retrieval_id=$2 AND state='started' FOR UPDATE`, id, retrieval).Scan(&offset, &before, &total)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrShareUnavailable
	}
	if err != nil {
		return err
	}
	if written < 0 || offset+written > size {
		return ErrShareInput
	}
	sent := max(before, offset+written)
	state := "interrupted"
	if sent == size {
		state = "completed"
	}
	event, err := t.Append(ctx, "FileShareRetrievalFinished", id, map[string]any{"retrieval_id": retrieval, "state": state, "bytes_sent": sent, "bytes_total": total + written})
	if err != nil {
		return err
	}
	tag, err := t.Tx.Exec(ctx, `UPDATE file_share_retrievals SET state=$3,bytes_sent=$4,bytes_total=$5,finished_event_id=$6,finished_at=clock_timestamp() WHERE share_id=$1 AND retrieval_id=$2 AND state='started'`, id, retrieval, state, sent, total+written, event)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return ErrShareUnavailable
	}
	return t.Tx.Commit(ctx)
}

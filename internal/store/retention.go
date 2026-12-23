package store

// Retention keeps files for a minimum period, holds them under legal hold,
// and deletes their bytes in two journaled phases.
//
// ELI5: deletion is "empty the box, keep the label". Phase one writes down,
// in one transaction, exactly which boxes will be emptied and why; nothing
// may start using the file after that. The custody layer then removes the
// bytes. Phase two checks every box is really empty and stamps the label.
// A crash between the phases leaves "removing", which any authorized caller
// resumes; it can never silently look like the bytes are still there.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

var (
	ErrRetentionInput  = errors.New("invalid retention command")
	ErrLegalHold       = errors.New("an active legal hold keeps this file")
	ErrRetentionPeriod = errors.New("the retention period does not allow this deletion yet")
	ErrFileInUse       = errors.New("file is still in use")
	// ErrFileDeleted is also ErrState, so callers that wait for a file to
	// become available treat a deleted file as never available.
	ErrFileDeleted = fmt.Errorf("file bytes were deleted under retention: %w", ErrState)
)

// InUseError names what still uses the file: current_path, delivery_active,
// workflow_run_active, exchange_open, check_running, recheck_pending,
// projection_pending or collection_active.
type InUseError struct{ Reason string }

func (e *InUseError) Error() string        { return "file is still in use: " + e.Reason }
func (e *InUseError) Is(target error) bool { return target == ErrFileInUse }

const MaxRetentionSeconds = 315360000 // ten years
const maxDeletionObjects = 4200

// expiredPart is how many files the search for expired ones reads at once.
const expiredPart = 10_000

// expiredAsk is how many of them one question about their use covers.
const expiredAsk = 100

var retentionKey = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)
var caseReference = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/-]{0,63}$`)

// ValidCaseReference says a legal hold's case reference has its shape: an
// opaque reference, never free text.
func ValidCaseReference(reference string) bool { return caseReference.MatchString(reference) }

type RetentionPolicy struct {
	Revision           int64  `json:"revision"`
	MinimumSeconds     int64  `json:"minimum_seconds"`
	ExpireAfterSeconds *int64 `json:"expire_after_seconds"`
	// ExpireRefusedAfterSeconds is a shorter limit for files whose content
	// failed its check, which nobody can release.
	ExpireRefusedAfterSeconds *int64    `json:"expire_refused_after_seconds,omitempty"`
	ChangedAt                 time.Time `json:"changed_at"`
}

type RetentionPolicyCommand struct {
	ExpectedRevision   int64  `json:"expected_revision"`
	MinimumSeconds     int64  `json:"minimum_seconds"`
	ExpireAfterSeconds *int64 `json:"expire_after_seconds"`
	// A command without it means the same as before there was one, and
	// leaves refused files to the limit for all files.
	ExpireRefusedAfterSeconds *int64 `json:"expire_refused_after_seconds,omitempty"`
}

type LegalHold struct {
	ID            string     `json:"hold_id"`
	FileID        string     `json:"file_id"`
	CaseReference string     `json:"case_reference"`
	PlacedAt      time.Time  `json:"placed_at"`
	ReleasedAt    *time.Time `json:"released_at,omitempty"`
}

type RetentionObject struct {
	Class    string `json:"class"`
	ObjectID string `json:"object_id"`
	Size     int64  `json:"size_bytes"`
	SHA256   string `json:"sha256"`
}

type FileDeletion struct {
	FileID         string            `json:"file_id"`
	Reason         string            `json:"reason"`
	State          string            `json:"state"`
	PolicyRevision *int64            `json:"policy_revision"`
	ObjectCount    int               `json:"object_count"`
	Objects        []RetentionObject `json:"-"`
	RequestedAt    time.Time         `json:"requested_at"`
	CompletedAt    *time.Time        `json:"completed_at,omitempty"`
}

// FileRetention explains, for one file, whether and when its bytes may go.
type FileRetention struct {
	ObservedAt    time.Time        `json:"observed_at"`
	FileID        string           `json:"file_id"`
	Size          int64            `json:"size_bytes"`
	SHA256        string           `json:"sha256"`
	AcceptedAt    time.Time        `json:"accepted_at"`
	State         string           `json:"state"`
	Refused       bool             `json:"refused,omitempty"`
	Policy        *RetentionPolicy `json:"policy"`
	DeletableFrom time.Time        `json:"deletable_from"`
	ExpiresAt     *time.Time       `json:"expires_at,omitempty"`
	Holds         []LegalHold      `json:"holds"`
	InUse         string           `json:"in_use,omitempty"`
	Deletion      *FileDeletion    `json:"deletion,omitempty"`
}

type RetentionResult struct {
	Policy   *RetentionPolicy `json:"policy,omitempty"`
	Hold     *LegalHold       `json:"hold,omitempty"`
	Deletion *FileDeletion    `json:"deletion,omitempty"`
	Replayed bool             `json:"replayed"`
}

func (t *Transaction) requireRoot(words ...string) error {
	if t.Root != "/" {
		return ErrForbidden
	}
	for _, w := range words {
		if !t.Has(w) {
			return ErrForbidden
		}
	}
	return nil
}

// retentionError maps a guard trigger's refusal (a race the Go pre-checks
// could not see) onto the same errors the pre-checks return.
func retentionError(err error) error {
	var pg *pgconn.PgError
	if !errors.As(err, &pg) {
		return err
	}
	switch {
	case pg.Code == "42501":
		return ErrForbidden
	case strings.Contains(pg.Message, "legal hold active"):
		return ErrLegalHold
	case strings.Contains(pg.Message, "minimum retention") || strings.Contains(pg.Message, "retention period"):
		return ErrRetentionPeriod
	case strings.HasPrefix(pg.Message, "file in use: "):
		return &InUseError{Reason: strings.TrimPrefix(pg.Message, "file in use: ")}
	case strings.Contains(pg.Message, "already being deleted") || strings.Contains(pg.Message, "deleted under retention"):
		return ErrFileDeleted
	case strings.Contains(pg.Message, "revision conflict") || strings.Contains(pg.Message, "policy changed"):
		return ErrRevision
	case pg.Code == "23505":
		return ErrState
	}
	return err
}

func (t *Transaction) retentionReplay(ctx context.Context, key, meaning string, out *RetentionResult) (bool, error) {
	var prior string
	var result []byte
	err := t.Tx.QueryRow(ctx, `SELECT request_hash,result FROM retention_commands WHERE actor_id=$1 AND request_key=$2`, t.Actor, key).Scan(&prior, &result)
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
	out.Replayed = true
	return true, nil
}

func (t *Transaction) retentionReceipt(ctx context.Context, key, meaning, event string, result *RetentionResult) error {
	b, err := json.Marshal(result)
	if err != nil {
		return err
	}
	_, err = t.Tx.Exec(ctx, `INSERT INTO retention_commands(tenant_id,partner_id,actor_id,request_key,request_hash,result,event_id) VALUES($1,$2,$3,$4,$5,$6,$7)`,
		t.Scope.Tenant, t.Scope.Partner, t.Actor, key, meaning, b, event)
	return err
}

func (t *Transaction) currentRetentionPolicy(ctx context.Context) (*RetentionPolicy, error) {
	p := &RetentionPolicy{}
	err := t.Tx.QueryRow(ctx, `SELECT r.revision,r.minimum_seconds,r.expire_after_seconds,r.expire_refused_after_seconds,e.happened_at FROM retention_policies r
		JOIN events e ON (e.tenant_id,e.partner_id,e.event_id)=(r.tenant_id,r.partner_id,r.changed_event_id) ORDER BY r.revision DESC LIMIT 1`).
		Scan(&p.Revision, &p.MinimumSeconds, &p.ExpireAfterSeconds, &p.ExpireRefusedAfterSeconds, &p.ChangedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	p.ChangedAt = p.ChangedAt.UTC()
	return p, nil
}

// RetentionPolicyForExport is the current policy, for a portable export,
// with the same authority as reading it.
func (t *Transaction) RetentionPolicyForExport(ctx context.Context) (*RetentionPolicy, error) {
	if t.Root != "/" || !(t.Has("admin") || t.Has("inspect") || t.Has("audit_read")) {
		return nil, ErrForbidden
	}
	return t.currentRetentionPolicy(ctx)
}

func (s *Store) RetentionPolicy(ctx context.Context, scope Scope) (*RetentionPolicy, error) {
	t, err := s.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	if t.Root != "/" || !(t.Has("admin") || t.Has("inspect") || t.Has("audit_read")) {
		return nil, ErrForbidden
	}
	p, err := t.currentRetentionPolicy(ctx)
	if err != nil {
		return nil, err
	}
	return p, t.Tx.Commit(ctx)
}

// SetRetentionPolicy appends the next policy revision. The minimum period
// refuses earlier deletion; expire_after makes files eligible for the
// retention sweep. Both count from the file's acceptance.
// ValidRetentionCommand checks a policy the way saving it would: a minimum
// of 0 to 10 years and an optional expiry of at least one hour and at least
// the minimum. Refused files may expire sooner than all files, never later.
func ValidRetentionCommand(c RetentionPolicyCommand) bool {
	if r := c.ExpireRefusedAfterSeconds; r != nil && (*r < 3600 || *r < c.MinimumSeconds || *r > MaxRetentionSeconds || c.ExpireAfterSeconds != nil && *r > *c.ExpireAfterSeconds) {
		return false
	}
	return c.ExpectedRevision >= 0 && c.MinimumSeconds >= 0 && c.MinimumSeconds <= MaxRetentionSeconds &&
		(c.ExpireAfterSeconds == nil || (*c.ExpireAfterSeconds >= 3600 && *c.ExpireAfterSeconds <= MaxRetentionSeconds && *c.ExpireAfterSeconds >= c.MinimumSeconds))
}

func (s *Store) SetRetentionPolicy(ctx context.Context, scope Scope, key string, c RetentionPolicyCommand) (*RetentionResult, error) {
	if !retentionKey.MatchString(key) || !ValidRetentionCommand(c) {
		return nil, ErrRetentionInput
	}
	data, _ := json.Marshal(c)
	meaning := secure.Digest(append([]byte("retention-policy\x00"), data...))
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	t, err := s.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	if err = t.requireRoot("admin", "accounts_manage"); err != nil {
		return nil, err
	}
	r := &RetentionResult{}
	if replayed, err := t.retentionReplay(ctx, key, meaning, r); err != nil || replayed {
		if err == nil {
			err = t.Reauthorize(ctx)
		}
		if err != nil {
			return nil, err
		}
		return r, t.Tx.Commit(ctx)
	}
	current, err := t.currentRetentionPolicy(ctx)
	if err != nil {
		return nil, err
	}
	revision := int64(1)
	if current != nil {
		revision = current.Revision + 1
	}
	if revision != c.ExpectedRevision+1 {
		return nil, ErrRevision
	}
	event, err := t.Append(ctx, "RetentionPolicyChanged", t.Scope.Partner, map[string]any{"request_key": key, "request_hash": meaning,
		"revision": revision, "minimum_seconds": c.MinimumSeconds, "expire_after_seconds": c.ExpireAfterSeconds, "expire_refused_after_seconds": c.ExpireRefusedAfterSeconds})
	if err != nil {
		return nil, err
	}
	if _, err = t.Tx.Exec(ctx, `INSERT INTO retention_policies(tenant_id,partner_id,revision,minimum_seconds,expire_after_seconds,expire_refused_after_seconds,actor_id,changed_event_id) VALUES($1,$2,$3,$4,$5,$6,$7,$8)`,
		t.Scope.Tenant, t.Scope.Partner, revision, c.MinimumSeconds, c.ExpireAfterSeconds, c.ExpireRefusedAfterSeconds, t.Actor, event); err != nil {
		return nil, retentionError(err)
	}
	if r.Policy, err = t.currentRetentionPolicy(ctx); err != nil {
		return nil, err
	}
	if err = t.retentionReceipt(ctx, key, meaning, event, r); err != nil {
		return nil, err
	}
	if err = t.Reauthorize(ctx); err != nil {
		return nil, err
	}
	return r, t.Tx.Commit(ctx)
}

func (t *Transaction) deletionOf(ctx context.Context, id string, lock bool) (*FileDeletion, error) {
	d := &FileDeletion{}
	var objects []byte
	query := `SELECT d.file_id::text,d.reason,d.state,d.policy_revision,d.objects,r.happened_at,c.happened_at FROM file_deletions d
		JOIN events r ON (r.tenant_id,r.partner_id,r.event_id)=(d.tenant_id,d.partner_id,d.requested_event_id)
		LEFT JOIN events c ON (c.tenant_id,c.partner_id,c.event_id)=(d.tenant_id,d.partner_id,d.completed_event_id) WHERE d.file_id=$1`
	if lock {
		query += ` FOR UPDATE OF d`
	}
	err := t.Tx.QueryRow(ctx, query, id).Scan(&d.FileID, &d.Reason, &d.State, &d.PolicyRevision, &objects, &d.RequestedAt, &d.CompletedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if json.Unmarshal(objects, &d.Objects) != nil {
		return nil, ErrIsolation
	}
	d.ObjectCount = len(d.Objects)
	d.RequestedAt = d.RequestedAt.UTC()
	if d.CompletedAt != nil {
		x := d.CompletedAt.UTC()
		d.CompletedAt = &x
	}
	return d, nil
}

func (t *Transaction) holdsOf(ctx context.Context, file string) ([]LegalHold, error) {
	rows, err := t.Tx.Query(ctx, `SELECT h.hold_id::text,h.file_id::text,h.case_reference,p.happened_at,r.happened_at FROM legal_holds h
		JOIN events p ON (p.tenant_id,p.partner_id,p.event_id)=(h.tenant_id,h.partner_id,h.placed_event_id)
		LEFT JOIN events r ON (r.tenant_id,r.partner_id,r.event_id)=(h.tenant_id,h.partner_id,h.released_event_id)
		WHERE h.file_id=$1 ORDER BY p.happened_at,h.hold_id LIMIT 101`, file)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	holds := []LegalHold{}
	for rows.Next() {
		var h LegalHold
		if err = rows.Scan(&h.ID, &h.FileID, &h.CaseReference, &h.PlacedAt, &h.ReleasedAt); err != nil {
			return nil, err
		}
		h.PlacedAt = h.PlacedAt.UTC()
		if h.ReleasedAt != nil {
			x := h.ReleasedAt.UTC()
			h.ReleasedAt = &x
		}
		holds = append(holds, h)
	}
	if len(holds) > 100 {
		return nil, ErrLimit
	}
	return holds, rows.Err()
}

func (t *Transaction) fileRetention(ctx context.Context, id string) (*FileRetention, error) {
	f, err := t.File(ctx, id)
	if err != nil {
		return nil, err
	}
	now, err := t.DatabaseTime(ctx)
	if err != nil {
		return nil, err
	}
	v := &FileRetention{ObservedAt: now.UTC(), FileID: f.ID, Size: f.Size, SHA256: f.SHA256, Holds: []LegalHold{}}
	if err = t.Tx.QueryRow(ctx, `SELECT happened_at FROM events WHERE event_id=$1`, f.EventID).Scan(&v.AcceptedAt); err != nil {
		return nil, err
	}
	v.AcceptedAt = v.AcceptedAt.UTC()
	if v.Policy, err = t.currentRetentionPolicy(ctx); err != nil {
		return nil, err
	}
	if err = t.Tx.QueryRow(ctx, `SELECT freightctl_file_refused($1,$2,$3)`, t.Scope.Tenant, t.Scope.Partner, id).Scan(&v.Refused); err != nil {
		return nil, err
	}
	v.DeletableFrom = v.AcceptedAt
	if v.Policy != nil {
		v.DeletableFrom = v.AcceptedAt.Add(time.Duration(v.Policy.MinimumSeconds) * time.Second)
		limit := v.Policy.ExpireAfterSeconds
		if v.Refused && v.Policy.ExpireRefusedAfterSeconds != nil {
			limit = v.Policy.ExpireRefusedAfterSeconds // the shorter one
		}
		if limit != nil {
			x := v.AcceptedAt.Add(time.Duration(*limit) * time.Second)
			v.ExpiresAt = &x
		}
	}
	if v.Holds, err = t.holdsOf(ctx, id); err != nil {
		return nil, err
	}
	if v.Deletion, err = t.deletionOf(ctx, id, false); err != nil {
		return nil, err
	}
	held := false
	for _, h := range v.Holds {
		held = held || h.ReleasedAt == nil
	}
	switch {
	case v.Deletion != nil:
		v.State = v.Deletion.State
	case held:
		v.State = "held"
	case v.DeletableFrom.After(v.ObservedAt):
		v.State = "retained"
	default:
		var busy *string
		if err = t.Tx.QueryRow(ctx, `SELECT freightctl_file_in_use($1,$2,$3)`, t.Scope.Tenant, t.Scope.Partner, id).Scan(&busy); err != nil {
			return nil, err
		}
		if busy != nil {
			v.State, v.InUse = "in_use", *busy
		} else if v.ExpiresAt != nil && !v.ExpiresAt.After(v.ObservedAt) {
			v.State = "expired"
		} else {
			v.State = "deletable"
		}
	}
	return v, nil
}

// FileRetention explains one file's retention state to a root caller who may
// inspect, audit or administer.
func (s *Store) FileRetention(ctx context.Context, scope Scope, id string) (*FileRetention, error) {
	if !ValidID(id) {
		return nil, ErrRetentionInput
	}
	t, err := s.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	if t.Root != "/" || !(t.Has("admin") || t.Has("inspect") || t.Has("audit_read")) {
		return nil, ErrForbidden
	}
	v, err := t.fileRetention(ctx, id)
	if err != nil {
		return nil, err
	}
	return v, t.Tx.Commit(ctx)
}

func (s *Store) PlaceLegalHold(ctx context.Context, scope Scope, key, file, reference string) (*RetentionResult, error) {
	if !retentionKey.MatchString(key) || !ValidID(file) || !caseReference.MatchString(reference) {
		return nil, ErrRetentionInput
	}
	meaning := secure.Digest([]byte("legal-hold-place\x00" + file + "\x00" + reference))
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	t, err := s.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	if err = t.requireRoot("admin", "audit_read"); err != nil {
		return nil, err
	}
	r := &RetentionResult{}
	if replayed, err := t.retentionReplay(ctx, key, meaning, r); err != nil || replayed {
		if err == nil {
			err = t.Reauthorize(ctx)
		}
		if err != nil {
			return nil, err
		}
		return r, t.Tx.Commit(ctx)
	}
	if _, err = t.File(ctx, file); err != nil {
		return nil, err
	}
	if d, err := t.deletionOf(ctx, file, false); err != nil || d != nil {
		if err == nil {
			err = ErrFileDeleted
		}
		return nil, err
	}
	id := secure.NewID()
	event, err := t.Append(ctx, "LegalHoldPlaced", id, map[string]string{"request_key": key, "request_hash": meaning, "file_id": file, "case_reference": reference})
	if err != nil {
		return nil, err
	}
	if _, err = t.Tx.Exec(ctx, `INSERT INTO legal_holds(tenant_id,partner_id,hold_id,file_id,case_reference,placed_by,placed_event_id) VALUES($1,$2,$3,$4,$5,$6,$7)`,
		t.Scope.Tenant, t.Scope.Partner, id, file, reference, t.Actor, event); err != nil {
		return nil, retentionError(err)
	}
	holds, err := t.holdsOf(ctx, file)
	if err != nil {
		return nil, err
	}
	for i := range holds {
		if holds[i].ID == id {
			r.Hold = &holds[i]
		}
	}
	if err = t.retentionReceipt(ctx, key, meaning, event, r); err != nil {
		return nil, err
	}
	if err = t.Reauthorize(ctx); err != nil {
		return nil, err
	}
	return r, t.Tx.Commit(ctx)
}

func (s *Store) ReleaseLegalHold(ctx context.Context, scope Scope, key, hold string) (*RetentionResult, error) {
	if !retentionKey.MatchString(key) || !ValidID(hold) {
		return nil, ErrRetentionInput
	}
	meaning := secure.Digest([]byte("legal-hold-release\x00" + hold))
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	t, err := s.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	if err = t.requireRoot("admin", "audit_read"); err != nil {
		return nil, err
	}
	r := &RetentionResult{}
	if replayed, err := t.retentionReplay(ctx, key, meaning, r); err != nil || replayed {
		if err == nil {
			err = t.Reauthorize(ctx)
		}
		if err != nil {
			return nil, err
		}
		return r, t.Tx.Commit(ctx)
	}
	var file string
	var released bool
	err = t.Tx.QueryRow(ctx, `SELECT file_id::text,released_event_id IS NOT NULL FROM legal_holds WHERE hold_id=$1 FOR UPDATE`, hold).Scan(&file, &released)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if released {
		return nil, ErrState
	}
	event, err := t.Append(ctx, "LegalHoldReleased", hold, map[string]string{"request_key": key, "request_hash": meaning, "file_id": file})
	if err != nil {
		return nil, err
	}
	if _, err = t.Tx.Exec(ctx, `UPDATE legal_holds SET released_by=$2,released_event_id=$3 WHERE hold_id=$1`, hold, t.Actor, event); err != nil {
		return nil, retentionError(err)
	}
	holds, err := t.holdsOf(ctx, file)
	if err != nil {
		return nil, err
	}
	for i := range holds {
		if holds[i].ID == hold {
			r.Hold = &holds[i]
		}
	}
	if err = t.retentionReceipt(ctx, key, meaning, event, r); err != nil {
		return nil, err
	}
	if err = t.Reauthorize(ctx); err != nil {
		return nil, err
	}
	return r, t.Tx.Commit(ctx)
}

// StartFileDeletion is phase one: it checks hold, retention period and use,
// records every object holding the content, and from then on the file is
// unavailable and cannot gain new references. If a deletion is already
// under way it returns that deletion so the caller can resume it.
func (s *Store) StartFileDeletion(ctx context.Context, scope Scope, key, file, reason string) (*RetentionResult, error) {
	if !retentionKey.MatchString(key) || !ValidID(file) || (reason != "operator" && reason != "retention_expired") {
		return nil, ErrRetentionInput
	}
	meaning := secure.Digest([]byte("file-deletion\x00" + file + "\x00" + reason))
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	t, err := s.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	if err = t.requireRoot("admin", "manage_paths"); err != nil {
		return nil, err
	}
	r := &RetentionResult{}
	replayed, err := t.retentionReplay(ctx, key, meaning, r)
	if err != nil {
		return nil, err
	}
	if _, err = t.Tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, t.Scope.Tenant+":"+t.Scope.Partner+":retention"); err != nil {
		return nil, err
	}
	existing, err := t.deletionOf(ctx, file, false)
	if err != nil {
		return nil, err
	}
	if replayed || existing != nil {
		if existing == nil {
			return nil, ErrIsolation
		}
		r.Deletion = existing
		if err = t.Reauthorize(ctx); err != nil {
			return nil, err
		}
		return r, t.Tx.Commit(ctx)
	}
	v, err := t.fileRetention(ctx, file)
	if err != nil {
		return nil, err
	}
	switch v.State {
	case "held":
		return nil, ErrLegalHold
	case "retained":
		return nil, ErrRetentionPeriod
	case "in_use":
		return nil, &InUseError{Reason: v.InUse}
	case "deletable":
		if reason == "retention_expired" {
			return nil, ErrRetentionPeriod
		}
	case "expired":
	default:
		return nil, ErrState
	}
	var wire, digest string
	var count int
	if err = t.Tx.QueryRow(ctx, `SELECT o::text,encode(sha256(convert_to(o::text,'UTF8')),'hex'),jsonb_array_length(o) FROM freightctl_file_objects($1,$2,$3) o`,
		t.Scope.Tenant, t.Scope.Partner, file).Scan(&wire, &digest, &count); err != nil {
		return nil, err
	}
	if count < 1 || count > maxDeletionObjects {
		return nil, ErrLimit
	}
	var revision *int64
	if v.Policy != nil {
		revision = &v.Policy.Revision
	}
	event, err := t.Append(ctx, "FileDeletionStarted", file, map[string]any{"request_key": key, "request_hash": meaning, "reason": reason,
		"policy_revision": revision, "object_count": count, "objects_sha256": digest, "size_bytes": v.Size, "sha256": v.SHA256})
	if err != nil {
		return nil, err
	}
	if _, err = t.Tx.Exec(ctx, `INSERT INTO file_deletions(tenant_id,partner_id,file_id,reason,policy_revision,objects,state,actor_id,requested_event_id) VALUES($1,$2,$3,$4,$5,$6::jsonb,'removing',$7,$8)`,
		t.Scope.Tenant, t.Scope.Partner, file, reason, revision, wire, t.Actor, event); err != nil {
		return nil, retentionError(err)
	}
	if r.Deletion, err = t.deletionOf(ctx, file, false); err != nil {
		return nil, err
	}
	if err = t.retentionReceipt(ctx, key, meaning, event, &RetentionResult{Deletion: r.Deletion}); err != nil {
		return nil, err
	}
	if err = t.Reauthorize(ctx); err != nil {
		return nil, err
	}
	return r, t.Tx.Commit(ctx)
}

// CompleteFileDeletion is phase two. absent must confirm every recorded
// object is gone from custody; only then is the deletion stamped complete.
func (s *Store) CompleteFileDeletion(ctx context.Context, scope Scope, file string, absent func([]RetentionObject) error) (*FileDeletion, error) {
	if !ValidID(file) {
		return nil, ErrRetentionInput
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	t, err := s.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	if err = t.requireRoot("admin", "manage_paths"); err != nil {
		return nil, err
	}
	d, err := t.deletionOf(ctx, file, true)
	if err != nil {
		return nil, err
	}
	if d == nil {
		return nil, ErrNotFound
	}
	if d.State == "deleted" {
		return d, t.Tx.Commit(ctx)
	}
	if err = absent(d.Objects); err != nil {
		return nil, err
	}
	var size int64
	var digest string
	if err = t.Tx.QueryRow(ctx, `SELECT size_bytes,sha256 FROM files WHERE file_id=$1`, file).Scan(&size, &digest); err != nil {
		return nil, err
	}
	event, err := t.Append(ctx, "FileBytesDeleted", file, map[string]any{"object_count": d.ObjectCount, "size_bytes": size, "sha256": digest})
	if err != nil {
		return nil, err
	}
	if _, err = t.Tx.Exec(ctx, `UPDATE file_deletions SET state='deleted',completed_event_id=$2 WHERE file_id=$1`, file, event); err != nil {
		return nil, retentionError(err)
	}
	if err = t.Reauthorize(ctx); err != nil {
		return nil, err
	}
	if d, err = t.deletionOf(ctx, file, false); err != nil {
		return nil, err
	}
	return d, t.Tx.Commit(ctx)
}

// InterruptedDeletion is one that began, so that the file is unavailable, but
// whose bytes were not confirmed gone, for example because the server died.
type InterruptedDeletion struct{ FileID, Reason string }

// InterruptedDeletions lists them, the longest waiting first. One that
// another program is just carrying out is among them; finishing it twice
// does no harm.
func (s *Store) InterruptedDeletions(ctx context.Context, scope Scope, limit int) ([]InterruptedDeletion, error) {
	if limit < 1 || limit > 100 {
		return nil, ErrRetentionInput
	}
	t, err := s.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	if err = t.requireRoot("admin", "manage_paths"); err != nil {
		return nil, err
	}
	rows, err := t.Tx.Query(ctx, `SELECT d.file_id::text,d.reason FROM file_deletions d JOIN events e ON (e.tenant_id,e.partner_id,e.event_id)=(d.tenant_id,d.partner_id,d.requested_event_id)
		WHERE d.state='removing' ORDER BY e.happened_at,d.file_id LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	list, err := pgx.CollectRows(rows, pgx.RowToStructByPos[InterruptedDeletion])
	if err != nil {
		return nil, err
	}
	return list, t.Tx.Commit(ctx)
}

// ExpiredFiles lists, oldest first, files whose limit has passed and
// that are not held, not in use and not already being deleted.
func (s *Store) ExpiredFiles(ctx context.Context, scope Scope, limit int) ([]string, error) {
	if limit < 1 || limit > 100 {
		return nil, ErrRetentionInput
	}
	t, err := s.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	if err = t.requireRoot("admin", "manage_paths"); err != nil {
		return nil, err
	}
	p, err := t.currentRetentionPolicy(ctx)
	if err != nil || p == nil || p.ExpireAfterSeconds == nil && p.ExpireRefusedAfterSeconds == nil {
		if err == nil {
			err = t.Tx.Commit(ctx)
		}
		return []string{}, err
	}
	// Files from before all are due, and those from before refused if they
	// failed their check; that is the later moment of the two.
	var all, refused *time.Time
	if err = t.Tx.QueryRow(ctx, `SELECT now-$1::bigint*interval '1 second',now-$2::bigint*interval '1 second' FROM (SELECT clock_timestamp() AS now) c`, p.ExpireAfterSeconds, p.ExpireRefusedAfterSeconds).Scan(&all, &refused); err != nil {
		return nil, err
	}
	until := refused
	if until == nil {
		until = all
	}
	// Most old files lie in a folder or are deleted, and there can be
	// millions. So the files are read in the order they arrived, a part at a
	// time.
	ids := []string{}
	last := acceptedFile{Event: "00000000-0000-0000-0000-000000000000"}
	for {
		rows, err := t.Tx.Query(ctx, `SELECT e.happened_at,e.event_id::text,e.resource_id::text FROM events e
			WHERE (e.tenant_id,e.partner_id)=($1,$2) AND e.kind='FileAccepted' AND e.happened_at<=$3 AND (e.happened_at,e.event_id)>($4,$5::uuid)
			ORDER BY e.happened_at,e.event_id LIMIT $6`, t.Scope.Tenant, t.Scope.Partner, *until, last.At, last.Event, expiredPart)
		if err != nil {
			return nil, err
		}
		part, err := pgx.CollectRows(rows, pgx.RowToStructByPos[acceptedFile])
		if err != nil {
			return nil, err
		}
		idle, err := t.withoutPlaceDeletionOrHold(ctx, part)
		if err != nil {
			return nil, err
		}
		for few := range slices.Chunk(idle, expiredAsk) {
			found, err := t.dueAmong(ctx, few, all, limit-len(ids))
			if err != nil {
				return nil, err
			}
			if ids = append(ids, found...); len(ids) >= limit {
				break
			}
		}
		if len(ids) >= limit || len(part) < expiredPart {
			break
		}
		last = part[len(part)-1]
	}
	return ids, t.Tx.Commit(ctx)
}

type acceptedFile struct {
	At          time.Time
	Event, File string
}

// withoutPlaceDeletionOrHold leaves out the files that lie in a folder, were
// deleted or are held. Each table is asked once about all of them, not once
// for each file. That matters when PostgreSQL's idea of how many rows a
// partner has is out of date, as after a large import: every index that
// starts with tenant and partner then looks equally good to it, and one that
// does not know the file makes it read all paths of the partner per question.
// Asked once, even the worst choice reads them once. QueryExecModeExec has
// PostgreSQL see the list itself while it plans; it then looks files up in it
// by hash, not by going through the list for every row.
func (t *Transaction) withoutPlaceDeletionOrHold(ctx context.Context, files []acceptedFile) ([]acceptedFile, error) {
	if len(files) == 0 {
		return nil, nil
	}
	list := make([]string, len(files))
	for i, f := range files {
		list[i] = f.File
	}
	rows, err := t.Tx.Query(ctx, `SELECT file_id::text FROM namespace_entries WHERE (tenant_id,partner_id)=($1::uuid,$2::uuid) AND NOT deleted AND file_id=ANY($3::uuid[])
		UNION ALL SELECT file_id::text FROM file_deletions WHERE (tenant_id,partner_id)=($1::uuid,$2::uuid) AND file_id=ANY($3::uuid[])
		UNION ALL SELECT file_id::text FROM legal_holds WHERE (tenant_id,partner_id)=($1::uuid,$2::uuid) AND released_event_id IS NULL AND file_id=ANY($3::uuid[])`,
		pgx.QueryExecModeExec, t.Scope.Tenant, t.Scope.Partner, list)
	if err != nil {
		return nil, err
	}
	kept := make(map[string]bool, len(files))
	var id string
	if _, err = pgx.ForEachRow(rows, []any{&id}, func() error { kept[id] = true; return nil }); err != nil {
		return nil, err
	}
	var idle []acceptedFile
	for _, f := range files {
		if !kept[f.File] {
			idle = append(idle, f)
		}
	}
	return idle, nil
}

// dueAmong says, in the same order, which of a few files are due: arrived
// before all, or refused by their check, and in use nowhere.
func (t *Transaction) dueAmong(ctx context.Context, files []acceptedFile, all *time.Time, limit int) ([]string, error) {
	list, events, at := make([]string, len(files)), make([]string, len(files)), make([]time.Time, len(files))
	for i, f := range files {
		list[i], events[i], at[i] = f.File, f.Event, f.At
	}
	rows, err := t.Tx.Query(ctx, `SELECT u.file::text FROM unnest($3::uuid[],$4::uuid[],$5::timestamptz[]) WITH ORDINALITY u(file,event,at,place)
		WHERE (SELECT f.accepted_event_id FROM files f WHERE (f.tenant_id,f.partner_id,f.file_id)=($1,$2,u.file))=u.event
		AND (u.at<=$6::timestamptz OR freightctl_file_refused($1,$2,u.file)) IS TRUE AND freightctl_file_in_use($1,$2,u.file) IS NULL
		ORDER BY u.place LIMIT $7`, t.Scope.Tenant, t.Scope.Partner, list, events, at, all, limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// RefuseDeletedRecovery refuses restoring, into this same partner, a source
// revision whose bytes this partner deleted under retention (in any phase).
// It takes the partner's retention lock first, so a deletion running at the
// same moment either finishes before this check sees it or waits until the
// restore commits and then treats the restored copy as a separate file.
// Another partner's or tenant's deletions are not visible here (row security)
// and a restore there is that custodian's own decision.
func (t *Transaction) RefuseDeletedRecovery(ctx context.Context, sourceTenant, sourcePartner, sourceFile string) error {
	if sourceTenant != t.Scope.Tenant || sourcePartner != t.Scope.Partner {
		return nil
	}
	if !ValidID(sourceFile) {
		return ErrRetentionInput
	}
	if _, err := t.Tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, t.Scope.Tenant+":"+t.Scope.Partner+":retention"); err != nil {
		return err
	}
	deleted, err := t.fileDeleted(ctx, sourceFile)
	if err != nil {
		return err
	}
	if deleted {
		return ErrFileDeleted
	}
	return nil
}

func (t *Transaction) fileDeleted(ctx context.Context, id string) (bool, error) {
	var deleted bool
	err := t.Tx.QueryRow(ctx, fileDeletedQuery, id).Scan(&deleted)
	return deleted, err
}

const fileDeletedQuery = `SELECT EXISTS(SELECT 1 FROM file_deletions WHERE file_id=$1)`

// DeletionLedgerEntry is one tombstone, enough to delete the same bytes again
// after a whole-system restore brought them back: the file ID plus the exact
// size and SHA-256 recorded when deletion started, so a ledger can never
// delete different bytes than the ones it names.
type DeletionLedgerEntry struct {
	FileID      string     `json:"file_id"`
	Size        int64      `json:"size_bytes"`
	SHA256      string     `json:"sha256"`
	Reason      string     `json:"reason"`
	State       string     `json:"state"`
	RequestedAt time.Time  `json:"requested_at"`
	CompletedAt *time.Time `json:"completed_at,omitempty"`
}

var ledgerDigest = regexp.MustCompile(`^[0-9a-f]{64}$`)

type DeletionLedgerPage struct {
	Entries []DeletionLedgerEntry `json:"entries"`
	Next    string                `json:"next,omitempty"`
}

// DeletionLedger pages through this partner's tombstones in file ID order for
// a root caller who may inspect, audit or administer.
func (s *Store) DeletionLedger(ctx context.Context, scope Scope, after string, limit int) (*DeletionLedgerPage, error) {
	if limit < 1 || limit > 1000 || after != "" && !ValidID(after) {
		return nil, ErrRetentionInput
	}
	t, err := s.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	if t.Root != "/" || !(t.Has("admin") || t.Has("inspect") || t.Has("audit_read")) {
		return nil, ErrForbidden
	}
	start := "00000000-0000-0000-0000-000000000000"
	if after != "" {
		start = after
	}
	rows, err := t.Tx.Query(ctx, `SELECT d.file_id::text,(r.payload->>'size_bytes')::bigint,r.payload->>'sha256',d.reason,d.state,r.happened_at,c.happened_at FROM file_deletions d
		JOIN events r ON (r.tenant_id,r.partner_id,r.event_id,r.kind)=(d.tenant_id,d.partner_id,d.requested_event_id,'FileDeletionStarted')
		LEFT JOIN events c ON (c.tenant_id,c.partner_id,c.event_id)=(d.tenant_id,d.partner_id,d.completed_event_id)
		WHERE d.file_id>$1::uuid ORDER BY d.file_id LIMIT $2`, start, limit+1)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	page := &DeletionLedgerPage{Entries: []DeletionLedgerEntry{}}
	for rows.Next() {
		var e DeletionLedgerEntry
		if err = rows.Scan(&e.FileID, &e.Size, &e.SHA256, &e.Reason, &e.State, &e.RequestedAt, &e.CompletedAt); err != nil {
			return nil, err
		}
		if !ledgerDigest.MatchString(e.SHA256) || e.Size < 0 {
			return nil, ErrIsolation
		}
		e.RequestedAt = e.RequestedAt.UTC()
		if e.CompletedAt != nil {
			x := e.CompletedAt.UTC()
			e.CompletedAt = &x
		}
		page.Entries = append(page.Entries, e)
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	if len(page.Entries) > limit {
		page.Entries = page.Entries[:limit]
		page.Next = page.Entries[limit-1].FileID
	}
	return page, t.Tx.Commit(ctx)
}

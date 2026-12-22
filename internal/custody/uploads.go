package custody

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/ctlplne/freightctl/internal/vpath"
)

const MaxUploadChunk int64 = 8 << 20
const MinUploadChunk int64 = 64 << 10

// A ticket nobody finishes ends by itself after DefaultUploadExpiry, or the
// time the server is configured with, which these bound. PostgreSQL holds
// every new ticket to the same bounds (migration 192).
const (
	DefaultUploadExpiry = 7 * 24 * time.Hour
	MinUploadExpiry     = time.Hour
	MaxUploadExpiry     = 30 * 24 * time.Hour
)

// ErrUploadExpired says the ticket's time ran out before it was finished.
var ErrUploadExpired = errors.New("the upload ticket expired; start a new one for the same file")

type CreateUpload struct {
	Path             string     `json:"path"`
	Size             int64      `json:"expected_size"`
	SHA256           string     `json:"expected_sha256"`
	ExpectedRevision *int64     `json:"expected_revision,omitempty"`
	Mode             *uint32    `json:"mode,omitempty"`
	Modified         *time.Time `json:"modified_at,omitempty"`
	// SegmentSize asks for a segmented session: aligned segments of this
	// many bytes (64 KiB multiples, 64 KiB to 8 MiB) may arrive in any
	// order over parallel connections. Omit it for an ordinary session.
	SegmentSize *int64 `json:"segment_size,omitempty"`
}

// ByteRange is a half-open received span [Start, End).
type ByteRange struct {
	Start int64 `json:"start"`
	End   int64 `json:"end"`
}
type UploadView struct {
	ID             string `json:"id"`
	Path           string `json:"path"`
	SFTPPath       string `json:"sftp_path,omitempty"`
	FTPSPath       string `json:"ftps_path,omitempty"`
	ExpectedSize   int64  `json:"expected_size"`
	ExpectedSHA256 string `json:"expected_sha256"`
	Offset         int64  `json:"committed_offset"`
	Chunks         int    `json:"chunk_count"`
	// For a segmented session committed_offset counts received bytes and
	// received_ranges (status reads only) says which spans are held.
	SegmentSize int64       `json:"segment_size,omitempty"`
	Received    []ByteRange `json:"received_ranges,omitempty"`
	State       string      `json:"state"`
	Revision    int64       `json:"revision"`
	Modified    time.Time   `json:"modified_at"`
	EventID     string      `json:"changed_event_id"`
	FileID      string      `json:"file_id,omitempty"`
	Acceptance  string      `json:"acceptance,omitempty"`
	// ExpiresAt is when an unfinished ticket ends by itself. Expired says
	// it did: the state is then "aborted", even in the moment before the
	// server has recorded the ending.
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
	Expired   bool       `json:"expired,omitempty"`
}
type UploadResult struct {
	Upload     UploadView  `json:"upload"`
	File       *store.File `json:"file,omitempty"`
	Replayed   bool        `json:"replayed"`
	Acceptance string      `json:"acceptance,omitempty"`
}

type UploadPage struct {
	Uploads               []UploadView `json:"uploads"`
	Next                  string       `json:"next,omitempty"`
	BlockedByAccessChange bool         `json:"blocked_by_access_change"`
}

func (s *Service) ListUploads(ctx context.Context, scope store.Scope, after string, limit int) (*UploadPage, error) {
	if (after != "" && !store.ValidID(after)) || limit < 1 || limit > 100 {
		return nil, ErrInput
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	t, err := s.DB.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	ids, blocked, err := t.OwnedUploadIDs(ctx, after, limit+1)
	if err != nil {
		return nil, err
	}
	page := &UploadPage{Uploads: make([]UploadView, 0, min(limit, len(ids))), BlockedByAccessChange: blocked}
	if len(ids) > limit {
		page.Next = ids[limit-1]
		ids = ids[:limit]
	}
	for _, id := range ids {
		u, err := t.Upload(ctx, id)
		if err != nil {
			return nil, err
		}
		if err = s.checkUploadStorage(u); err != nil {
			return nil, err
		}
		view, err := uploadViewWithAcceptance(ctx, t, u)
		if err != nil {
			return nil, err
		}
		page.Uploads = append(page.Uploads, view)
	}
	if err = t.Reauthorize(ctx); err != nil {
		return nil, err
	}
	return page, t.Tx.Commit(ctx)
}

type uploadTarget struct {
	UploadTarget
	ParentID       string
	ParentRevision int64
}

func (s *Service) prepareUploadTarget(ctx context.Context, t *store.Transaction, u *store.UploadSession) (UploadTarget, error) {
	var target uploadTarget
	if err := json.Unmarshal(u.Target, &target); err != nil {
		return UploadTarget{}, store.ErrState
	}
	actual, err := prepareTarget(ctx, t, &target.UploadTarget)
	if err != nil {
		return UploadTarget{}, err
	}
	parent, err := t.Entry(ctx, vpath.Parent(actual))
	if err != nil {
		return UploadTarget{}, err
	}
	if parent.ID != target.ParentID || parent.Revision != target.ParentRevision {
		return UploadTarget{}, store.ErrRevision
	}
	return target.UploadTarget, nil
}

// WritableUploadStatus rechecks the current destination before a protocol
// accepts more bytes. Ordinary status remains an owned historical read.
func (s *Service) WritableUploadStatus(ctx context.Context, scope store.Scope, id string) (*UploadView, error) {
	view, err := s.writableUploadStatus(ctx, scope, id)
	return view, s.endIfExpired(ctx, scope, id, err)
}

func (s *Service) writableUploadStatus(ctx context.Context, scope store.Scope, id string) (*UploadView, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	t, err := s.DB.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	u, err := t.Upload(ctx, id)
	if err != nil {
		return nil, err
	}
	if err = s.checkUploadStorage(u); err != nil {
		return nil, err
	}
	if u.Expired || u.EndedByExpiry {
		return nil, ErrUploadExpired
	}
	if u.State != "open" {
		return nil, store.ErrState
	}
	if _, err = s.prepareUploadTarget(ctx, t, u); err != nil {
		return nil, err
	}
	view, err := uploadView(u)
	if err != nil {
		return nil, err
	}
	if err = t.Reauthorize(ctx); err != nil {
		return nil, err
	}
	if err = t.Tx.Commit(ctx); err != nil {
		return nil, err
	}
	return &view, nil
}

func uploadView(u *store.UploadSession) (UploadView, error) {
	var target UploadTarget
	if err := json.Unmarshal(u.Target, &target); err != nil {
		return UploadView{}, store.ErrState
	}
	view := UploadView{ID: u.ID, Path: target.Path, ExpectedSize: u.ExpectedSize, ExpectedSHA256: u.ExpectedSHA, Offset: u.Offset, Chunks: u.Chunks, SegmentSize: u.SegmentSize, State: u.State, Revision: u.Revision, Modified: u.Modified, EventID: u.EventID, FileID: u.FileID}
	if u.SegmentSize == 0 {
		view.SFTPPath, view.FTPSPath = "/.freightctl/uploads/"+u.ID, "/.freightctl/uploads/"+u.ID
	}
	// Answers give instants in UTC, whatever zone the server runs in.
	view.Modified = view.Modified.UTC()
	if u.ExpiresAt != nil {
		at := u.ExpiresAt.UTC()
		view.ExpiresAt = &at
	}
	if u.Expired {
		view.State = "aborted"
	}
	view.Expired = u.Expired || u.EndedByExpiry
	return view, nil
}

func uploadViewWithAcceptance(ctx context.Context, t *store.Transaction, u *store.UploadSession) (UploadView, error) {
	view, err := uploadView(u)
	if err != nil {
		return view, err
	}
	if u.FileID != "" {
		file, err := t.File(ctx, u.FileID)
		if err != nil {
			return view, err
		}
		view.Acceptance = Acceptance(file)
	}
	return view, nil
}

// finishUpload saves an upload command's answer and commits it. committing
// runs just before the commit, from when its outcome may be uncertain.
func finishUpload(ctx context.Context, t *store.Transaction, key, meaning string, u *store.UploadSession, file *store.File, committing ...func()) (*UploadResult, error) {
	view, err := uploadView(u)
	if err != nil {
		return nil, err
	}
	result := &UploadResult{Upload: view, File: file}
	if file != nil {
		result.Acceptance = Acceptance(file)
		result.Upload.Acceptance = result.Acceptance
	}
	if err = t.SaveUploadReceipt(ctx, key, meaning, u.ID, result); err != nil {
		return nil, err
	}
	if err = t.Reauthorize(ctx); err != nil {
		return nil, err
	}
	for _, f := range committing {
		f()
	}
	if err = t.Tx.Commit(ctx); err != nil {
		return nil, err
	}
	return result, nil
}
func replayUpload(ctx context.Context, t *store.Transaction, key, meaning, storageID string) (*UploadResult, error) {
	data, err := t.ReplayUpload(ctx, key, meaning)
	if err != nil || data == nil {
		return nil, err
	}
	result := &UploadResult{}
	if err = json.Unmarshal(data, result); err != nil {
		return nil, err
	}
	u, err := t.Upload(ctx, result.Upload.ID)
	if err != nil {
		return nil, err
	}
	if storageID != "" && u.StorageID != storageID {
		return nil, ErrStorageIdentity
	}
	if err = t.Reauthorize(ctx); err != nil {
		return nil, err
	}
	if err = t.Tx.Commit(ctx); err != nil {
		return nil, err
	}
	result.Replayed = true
	return result, nil
}
func (s *Service) CreateUpload(ctx context.Context, scope store.Scope, key string, input CreateUpload) (*UploadResult, error) {
	result, err := s.createUpload(ctx, scope, key, input, "")
	if err == nil && !result.Replayed {
		s.tidyUploads(ctx, scope)
	}
	return result, err
}

// createUpload opens a ticket. One for a form submission is that
// submission's business: it neither counts toward its owner's open tickets
// nor appears among them.
func (s *Service) createUpload(ctx context.Context, scope store.Scope, key string, input CreateUpload, submission string) (*UploadResult, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if s.Disk == nil {
		return nil, ErrStorageIdentity
	}
	if err := s.Disk.CheckIdentity(); err != nil {
		return nil, err
	}
	canonical, err := vpath.Canonical(input.Path)
	if err != nil || canonical == "/" || vpath.ControlPath(canonical) {
		return nil, vpath.ErrPath
	}
	input.Path = canonical
	if input.Size < 0 || input.Size > s.MaxFile || !digestPattern.MatchString(input.SHA256) || input.Mode != nil && *input.Mode > 0777 {
		return nil, ErrInput
	}
	if input.SegmentSize != nil && !validSegmentSize(*input.SegmentSize, input.Size) {
		return nil, ErrInput
	}
	if input.Modified != nil {
		value := input.Modified.UTC().Truncate(time.Microsecond)
		input.Modified = &value
	}
	t, err := s.DB.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	if err = t.Require("write"); err != nil {
		return nil, err
	}
	meaning := store.UploadMeaning(struct {
		Operation, Root string
		Authority       int64
		Input           CreateUpload
	}{"create", t.Root, t.AuthorityRevision, input})
	result, err := replayUpload(ctx, t, key, meaning, s.Disk.Identity())
	if err != nil || result != nil {
		return result, err
	}
	target := UploadTarget{Path: input.Path, ExpectedRevision: input.ExpectedRevision, Mode: input.Mode, Modified: input.Modified}
	actual, err := prepareTarget(ctx, t, &target)
	if err != nil {
		return nil, err
	}
	parent, err := t.Entry(ctx, vpath.Parent(actual))
	if err != nil {
		return nil, err
	}
	if submission == "" {
		var count int
		if err = t.Tx.QueryRow(ctx, `SELECT count(*) FROM upload_sessions WHERE actor_id=$1 AND state='open' AND submission_id IS NULL`, t.Actor).Scan(&count); err != nil {
			return nil, err
		}
		if count >= 128 {
			return nil, store.ErrLimit
		}
	}
	encoded, err := json.Marshal(uploadTarget{UploadTarget: target, ParentID: parent.ID, ParentRevision: parent.Revision})
	if err != nil {
		return nil, err
	}
	now, err := t.DatabaseTime(ctx)
	if err != nil {
		return nil, err
	}
	expiry := s.UploadExpiry
	if expiry == 0 {
		expiry = DefaultUploadExpiry
	}
	if expiry < MinUploadExpiry || expiry > MaxUploadExpiry {
		return nil, ErrInput
	}
	if submission != "" {
		expiry = store.SubmissionPatience // the submission itself waits no longer
	}
	expires := now.Add(expiry).UTC().Truncate(time.Microsecond)
	u := &store.UploadSession{ID: secure.NewID(), StorageID: s.Disk.Identity(), Actor: t.Actor, Root: t.Root, Authority: t.AuthorityRevision, Target: encoded, ExpectedSize: input.Size, ExpectedSHA: input.SHA256, State: "open", Revision: 1, ExpiresAt: &expires, Submission: submission}
	if input.SegmentSize != nil {
		u.SegmentSize = *input.SegmentSize
	}
	if err = t.Reauthorize(ctx); err != nil {
		return nil, err
	}
	if err = t.SaveUpload(ctx, nil, u, "UploadSessionCreated", nil); err != nil {
		return nil, err
	}
	return finishUpload(ctx, t, key, meaning, u, nil)
}
func (s *Service) UploadStatus(ctx context.Context, scope store.Scope, id string) (*UploadView, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	t, err := s.DB.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	u, err := t.Upload(ctx, id)
	if err != nil {
		return nil, err
	}
	if err = s.checkUploadStorage(u); err != nil {
		return nil, err
	}
	view, err := uploadViewWithAcceptance(ctx, t, u)
	if err != nil {
		return nil, err
	}
	if u.SegmentSize > 0 {
		chunks, err := t.UploadChunks(ctx, id)
		if err != nil {
			return nil, err
		}
		view.Received = receivedRanges(chunks)
	}
	if err = t.Reauthorize(ctx); err != nil {
		return nil, err
	}
	if err = t.Tx.Commit(ctx); err != nil {
		return nil, err
	}
	return &view, nil
}

// validSegmentSize keeps every segment a whole number of 64 KiB blocks,
// no larger than one ordinary chunk, and at most 4096 per session.
func validSegmentSize(segment, size int64) bool {
	return segment >= MinUploadChunk && segment <= MaxUploadChunk && segment%MinUploadChunk == 0 && size <= 4096*segment
}

// SegmentLength is the exact size of the segment that starts at offset,
// or zero when offset is not a segment start of this session.
func SegmentLength(segment, size, offset int64) int64 {
	if segment <= 0 || offset < 0 || offset >= size || offset%segment != 0 {
		return 0
	}
	return min(segment, size-offset)
}

// receivedRanges merges stored segments (already ordered by offset) into
// the spans a resuming sender can skip.
func receivedRanges(chunks []store.UploadChunk) []ByteRange {
	out := []ByteRange{}
	for _, c := range chunks {
		if n := len(out); n > 0 && out[n-1].End == c.Offset {
			out[n-1].End += c.Size
			continue
		}
		out = append(out, ByteRange{Start: c.Offset, End: c.Offset + c.Size})
	}
	return out
}
func (s *Service) AppendUpload(ctx context.Context, scope store.Scope, id, key string, offset, size int64, digest string, body io.Reader) (*UploadResult, error) {
	return s.AppendPiece(ctx, scope, id, key, offset, &Piece{Size: size, SHA256: digest, body: body}, false)
}

// AppendPiece adds a piece to its upload in one short transaction, which
// checks everything as it is now, and drops it if it does not belong there.
// strictOffset is tus's rule: only the current offset, no replay of old ones.
func (s *Service) AppendPiece(ctx context.Context, scope store.Scope, id, key string, offset int64, p *Piece, strictOffset bool) (*UploadResult, error) {
	defer p.Discard()
	result, err := s.appendUpload(ctx, scope, id, key, offset, p, strictOffset)
	return result, s.endIfExpired(ctx, scope, id, err)
}

// TUS recovers progress with HEAD. Its offset precondition must hold under the
// same lock as acceptance,even when an ordinary idempotency receipt exists.
func (s *Service) AppendUploadAtCurrentOffset(ctx context.Context, scope store.Scope, id, key string, offset, size int64, digest string, body io.Reader) (*UploadResult, error) {
	return s.AppendPiece(ctx, scope, id, key, offset, &Piece{Size: size, SHA256: digest, body: body}, true)
}

func (s *Service) appendUpload(ctx context.Context, scope store.Scope, id, key string, offset int64, p *Piece, strictOffset bool) (*UploadResult, error) {
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	size, digest := p.Size, p.SHA256
	if offset < 0 || size < 1 || size > MaxUploadChunk || !digestPattern.MatchString(digest) {
		return nil, ErrInput
	}
	t, err := s.DB.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	if err = t.UploadLock(ctx, id); err != nil {
		return nil, err
	}
	u, err := t.Upload(ctx, id)
	if err != nil {
		return nil, err
	}
	if err = s.checkUploadStorage(u); err != nil {
		return nil, err
	}
	if strictOffset && (u.Expired || u.EndedByExpiry) {
		return nil, ErrUploadExpired
	}
	if strictOffset && (u.SegmentSize > 0 || offset != u.Offset) {
		return nil, store.ErrRevision
	}
	meaning := store.UploadMeaning(struct {
		Operation, ID string
		Offset, Size  int64
		SHA           string
	}{"append", id, offset, size, digest})
	result, err := replayUpload(ctx, t, key, meaning, s.Disk.Identity())
	if err != nil || result != nil {
		return result, err
	}
	if u.Expired || u.EndedByExpiry {
		return nil, ErrUploadExpired
	}
	if u.State != "open" {
		return nil, store.ErrState
	}
	if u.ExpectedSize > s.MaxFile {
		return nil, ErrCapacity
	}
	if u.SegmentSize > 0 {
		// A segment is exactly its aligned span. A second copy of a held
		// segment changes nothing: the same bytes answer with the current
		// state, different bytes are a conflict, never a replacement.
		if size != SegmentLength(u.SegmentSize, u.ExpectedSize, offset) {
			return nil, ErrInput
		}
		held, err := t.UploadChunkAt(ctx, id, offset)
		if err != nil {
			return nil, err
		}
		if held != nil {
			if held.Size != size || held.SHA256 != digest {
				return nil, store.ErrConflict
			}
			return finishUpload(ctx, t, key, meaning, u, nil)
		}
	} else {
		if offset != u.Offset {
			return nil, store.ErrRevision
		}
		if size > u.ExpectedSize-offset || size < MinUploadChunk && offset+size != u.ExpectedSize {
			return nil, ErrInput
		}
	}
	if u.Chunks >= 4096 {
		return nil, store.ErrLimit
	}
	if _, err = s.prepareUploadTarget(ctx, t, u); err != nil {
		return nil, err
	}
	if err = t.Reauthorize(ctx); err != nil {
		return nil, err
	}
	if err = s.StorageTurn(ctx, t); err != nil {
		return nil, err
	}
	object, err := p.store(ctx, s, scope)
	if err != nil {
		return nil, err
	}
	chunk := &store.UploadChunk{Offset: offset, Size: size, SHA256: digest, ObjectID: object}
	if err = s.checkUploadStorage(u); err != nil {
		return nil, err
	}
	// A stale process can leave a new orphan, never change an already recorded chunk.
	if err = t.Reauthorize(ctx); err != nil {
		return nil, err
	}
	next := *u
	next.Offset += size
	next.Chunks++
	next.Revision++
	if err = t.SaveUpload(ctx, u, &next, "UploadCheckpointed", chunk); err != nil {
		return nil, err
	}
	return finishUpload(ctx, t, key, meaning, &next, nil, p.keep)
}

// AbortUpload stops an open ticket and removes its pieces. An accepted file
// is never deleted: a completed ticket cannot be aborted.
func (s *Service) AbortUpload(ctx context.Context, scope store.Scope, id, key string) (*UploadResult, error) {
	result, err := s.abortUpload(ctx, scope, id, key)
	if err == nil {
		_ = s.reclaimPieces(ctx, scope, id)
	}
	return result, err
}

func (s *Service) abortUpload(ctx context.Context, scope store.Scope, id, key string) (*UploadResult, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	t, err := s.DB.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	if err = t.UploadLock(ctx, id); err != nil {
		return nil, err
	}
	u, err := t.Upload(ctx, id)
	if err != nil {
		return nil, err
	}
	meaning := store.UploadMeaning(struct{ Operation, ID string }{"abort", id})
	result, err := replayUpload(ctx, t, key, meaning, "")
	if err != nil || result != nil {
		return result, err
	}
	if u.State == "completed" {
		return nil, store.ErrState
	}
	if u.State == "aborted" {
		return finishUpload(ctx, t, key, meaning, u, nil)
	}
	if u.State != "open" {
		return nil, store.ErrState
	}
	next := *u
	next.State = "aborted"
	next.Revision++
	if err = t.SaveUpload(ctx, u, &next, "UploadAborted", nil); err != nil {
		return nil, err
	}
	return finishUpload(ctx, t, key, meaning, &next, nil)
}

// CompleteUpload assembles and accepts the whole file, or rejects the ticket
// when its bytes do not match the declared SHA-256. Either way the ticket is
// finished, so its pieces are removed once that is committed, except when a
// stored piece was damaged on the disk: then they stay as evidence.
func (s *Service) CompleteUpload(ctx context.Context, scope store.Scope, id, key string) (*UploadResult, error) {
	return s.completeUploadWith(ctx, scope, id, key, nil)
}

// completeUploadWith also does what bind says in the transaction that accepts
// the file.
func (s *Service) completeUploadWith(ctx context.Context, scope store.Scope, id, key string, bind func(context.Context, *store.Transaction, *store.File) error) (*UploadResult, error) {
	result, err := s.completeUpload(ctx, scope, id, key, bind)
	if err == nil || errors.Is(err, ErrIntegrity) {
		_ = s.reclaimPieces(ctx, scope, id)
	}
	return result, s.endIfExpired(ctx, scope, id, err)
}

func (s *Service) completeUpload(ctx context.Context, scope store.Scope, id, key string, bind func(context.Context, *store.Transaction, *store.File) error) (*UploadResult, error) {
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	meaning := store.UploadMeaning(struct{ Operation, ID string }{"complete", id})
	t, err := s.DB.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	ready, result, err := s.wholeUpload(ctx, t, id, key, meaning, false)
	if err != nil || result != nil {
		return result, err
	}
	if err = s.StorageTurn(ctx, t); err != nil {
		return nil, err
	}
	in, err := s.Disk.reserve(Name(scope.Tenant, scope.Partner, secure.NewID()), ready.ExpectedSize, s.MaxStored)
	if err != nil {
		return nil, err
	}
	defer in.discard()
	// Reading every piece and hashing the whole file can take a while, so
	// no lock is held meanwhile, not even this ticket's: if it changed, the
	// check below finds out.
	t.Tx.Rollback(ctx)
	source := &uploadReader{ctx: ctx, disk: s.Disk, scope: scope, chunks: ready.chunks}
	assembled := in.receive(source, ready.ExpectedSize, ready.ExpectedSHA)
	source.Close()
	if assembled != nil && !errors.Is(assembled, ErrIntegrity) {
		return nil, assembled
	}
	if t, err = s.DB.Begin(ctx, scope); err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	// Another request may have finished or stopped the ticket meanwhile.
	u, result, err := s.wholeUpload(ctx, t, id, key, meaning, true)
	if err != nil || result != nil {
		return result, err
	}
	if u.Revision != ready.Revision {
		return nil, store.ErrState
	}
	if assembled != nil {
		next := *u.UploadSession
		next.State = "rejected"
		next.Revision++
		// The sender's bytes were wrong: the pieces are useless and go. But
		// if a stored piece no longer matches the SHA-256 recorded when it
		// was sealed, the storage changed it; keep them all so a storage
		// check can still show the damaged one.
		next.DamagedPiece = source.damaged
		if err = t.SaveUpload(ctx, u.UploadSession, &next, "UploadRejected", nil); err != nil {
			return nil, err
		}
		result, err := finishUpload(ctx, t, key, meaning, &next, nil)
		if err != nil {
			return nil, err
		}
		return result, ErrIntegrity
	}
	if err = s.StorageTurn(ctx, t); err != nil {
		return nil, err
	}
	file := &store.File{ID: in.object(), Size: u.ExpectedSize, SHA256: u.ExpectedSHA, Policy: "integrity-only-v1"}
	if err = t.ConfigureIntakeFile(ctx, file); err != nil {
		return nil, err
	}
	if err = in.publish(file.Size, file.SHA256); err != nil {
		return nil, err
	}
	acceptedKey := "upload-file-" + id
	if err = t.AcceptUpload(ctx, acceptedKey, pathMeaning(file.Size, file.SHA256, u.actual, &u.target), file, id, u.StorageID); err != nil {
		return nil, err
	}
	command := targetCommand(&u.target, file.ID)
	held, err := t.BindIntake(ctx, file, s.Disk.Identity(), &command)
	if err != nil {
		return nil, err
	}
	if !held {
		if _, err = t.ApplyPathCommand(ctx, acceptedKey, command, s.NamespaceMaxEntries); err != nil {
			return nil, err
		}
	}
	if bind != nil {
		if err = bind(ctx, t, file); err != nil {
			return nil, err
		}
	}
	next := *u.UploadSession
	next.State = "completed"
	next.FileID = file.ID
	next.Revision++
	if err = t.SaveUpload(ctx, u.UploadSession, &next, "UploadCompleted", nil); err != nil {
		return nil, err
	}
	return finishUpload(ctx, t, key, meaning, &next, file, in.keep)
}

// wholeUpload is an open ticket that holds every byte of its file.
type wholeUpload struct {
	*store.UploadSession
	target UploadTarget
	actual string
	chunks []store.UploadChunk
}

// wholeUpload finds a ticket ready to become a file, under its lock and its
// folder's. A completion already answered, or already done, comes back as
// the result instead. A ticket whose time ran out while its pieces were
// being put together may still finish, so begun skips that check.
func (s *Service) wholeUpload(ctx context.Context, t *store.Transaction, id, key, meaning string, begun bool) (*wholeUpload, *UploadResult, error) {
	if err := t.UploadLock(ctx, id); err != nil {
		return nil, nil, err
	}
	u, err := t.Upload(ctx, id)
	if err != nil {
		return nil, nil, err
	}
	if err = s.checkUploadStorage(u); err != nil {
		return nil, nil, err
	}
	result, err := replayUpload(ctx, t, key, meaning, s.Disk.Identity())
	if err != nil {
		return nil, nil, err
	}
	if result != nil {
		if result.Upload.State == "rejected" {
			return nil, result, ErrIntegrity
		}
		return nil, result, nil
	}
	if u.State == "completed" {
		file, err := t.File(ctx, u.FileID)
		if err != nil {
			return nil, nil, err
		}
		result, err = finishUpload(ctx, t, key, meaning, u, file)
		return nil, result, err
	}
	if !begun && u.Expired || u.EndedByExpiry {
		return nil, nil, ErrUploadExpired
	}
	if u.State != "open" {
		return nil, nil, store.ErrState
	}
	if u.Offset != u.ExpectedSize {
		return nil, nil, store.ErrRevision
	}
	if u.ExpectedSize > s.MaxFile {
		return nil, nil, ErrCapacity
	}
	target, err := s.prepareUploadTarget(ctx, t, u)
	if err != nil {
		return nil, nil, err
	}
	actual, err := vpath.Resolve(t.Root, target.Path)
	if err != nil {
		return nil, nil, err
	}
	chunks, err := t.UploadChunks(ctx, id)
	if err != nil {
		return nil, nil, err
	}
	offset := int64(0)
	for _, c := range chunks {
		if c.Offset != offset {
			return nil, nil, store.ErrState
		}
		offset += c.Size
	}
	if len(chunks) != u.Chunks || offset != u.ExpectedSize {
		return nil, nil, store.ErrState
	}
	if err = t.Reauthorize(ctx); err != nil {
		return nil, nil, err
	}
	return &wholeUpload{UploadSession: u, target: target, actual: actual, chunks: chunks}, nil, nil
}

// reclaimPieces removes the stored pieces of one finished upload and records
// that they are gone. The upload's outcome is already committed, so an error
// changes nothing for the caller: the pieces stay marked "removing" and the
// account's next new upload tries again. Removing a piece twice is harmless,
// so two processes may work on the same upload.
func (s *Service) reclaimPieces(ctx context.Context, scope store.Scope, id string) error {
	if s.Disk == nil {
		return nil
	}
	if err := s.Disk.CheckIdentity(); err != nil {
		return err
	}
	// Finish even if the client that asked has already gone.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	t, err := s.DB.Begin(ctx, scope)
	if err != nil {
		return err
	}
	pieces, err := t.UploadReclaimPieces(ctx, id, s.Disk.Identity())
	t.Tx.Rollback(ctx)
	if err != nil || pieces == nil {
		return err
	}
	for _, piece := range pieces {
		if err = ctx.Err(); err != nil {
			return err
		}
		if err = s.Disk.remove(Name(scope.Tenant, scope.Partner, piece)); err != nil {
			return err
		}
	}
	if err = s.Disk.sync(); err != nil {
		return err
	}
	for _, piece := range pieces {
		gone, err := s.Disk.absent(Name(scope.Tenant, scope.Partner, piece))
		if err != nil {
			return err
		}
		if !gone {
			return ErrDeletionIncomplete
		}
	}
	if t, err = s.DB.Begin(ctx, scope); err != nil {
		return err
	}
	defer t.Tx.Rollback(ctx)
	if err = t.FinishUploadReclaim(ctx, id); err != nil {
		return err
	}
	return t.Tx.Commit(ctx)
}

// endIfExpired records the end of a ticket that was just refused because its
// time is up, and removes its pieces. The refusal stands either way.
func (s *Service) endIfExpired(ctx context.Context, scope store.Scope, id string, refusal error) error {
	if errors.Is(refusal, ErrUploadExpired) {
		_ = s.expireUpload(ctx, scope, id)
	}
	return refusal
}

// expireUpload ends one ticket whose time is up and removes its pieces.
func (s *Service) expireUpload(ctx context.Context, scope store.Scope, id string) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	t, err := s.DB.Begin(ctx, scope)
	if err != nil {
		return err
	}
	defer t.Tx.Rollback(ctx)
	if ended, err := t.ExpireUpload(ctx, id); err != nil || !ended {
		return err
	}
	if err = t.Tx.Commit(ctx); err != nil {
		return err
	}
	return s.reclaimPieces(ctx, scope, id)
}

// tidyUploads clears what this account left behind: up to two tickets whose
// time is up, and up to two finished uploads whose pieces an earlier crash,
// or a server from before pieces were removed, left on the disk. A new
// upload can leave at most one of each, so an account that keeps uploading
// also clears its past. It only looks, in one transaction, when there is
// nothing to clear.
func (s *Service) tidyUploads(ctx context.Context, scope store.Scope) {
	if s.Disk == nil {
		return
	}
	t, err := s.DB.Begin(ctx, scope)
	if err != nil {
		return
	}
	expired, err := t.ExpiredUploads(ctx, 2)
	var left []string
	if err == nil {
		left, err = t.PendingUploadReclaims(ctx, s.Disk.Identity(), 2)
	}
	t.Tx.Rollback(ctx)
	if err != nil {
		return
	}
	for _, id := range expired {
		if s.expireUpload(ctx, scope, id) != nil {
			return
		}
	}
	for _, id := range left {
		if s.reclaimPieces(ctx, scope, id) != nil {
			return
		}
	}
}

type uploadReader struct {
	ctx     context.Context
	disk    *Disk
	scope   store.Scope
	chunks  []store.UploadChunk
	index   int
	current *os.File
	// damaged is the offset of a piece whose stored bytes changed since it
	// was sealed.
	damaged *int64
}

func (r *uploadReader) Close() error {
	if r.current != nil {
		err := r.current.Close()
		r.current = nil
		return err
	}
	return nil
}
func (r *uploadReader) Read(p []byte) (int, error) {
	for {
		if err := r.ctx.Err(); err != nil {
			return 0, err
		}
		if r.current == nil {
			if r.index >= len(r.chunks) {
				return 0, io.EOF
			}
			c := r.chunks[r.index]
			f, err := r.disk.VerifiedContext(r.ctx, Name(r.scope.Tenant, r.scope.Partner, c.ObjectID), c.Size, c.SHA256)
			if err != nil {
				if errors.Is(err, ErrIntegrity) {
					offset := c.Offset
					r.damaged = &offset
				}
				return 0, err
			}
			r.current = f
			r.index++
		}
		n, err := r.current.Read(p)
		if err == io.EOF {
			r.current.Close()
			r.current = nil
			if n > 0 {
				return n, nil
			}
			continue
		}
		return n, err
	}
}

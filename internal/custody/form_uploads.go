package custody

import (
	"context"
	"errors"
	"fmt"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
)

// SubmissionUpload says how far a submission's file has come, so its sender
// can go on from there. Think of a page in a book: whoever comes back opens
// it at the bookmark instead of at the first line.
type SubmissionUpload struct {
	ID string `json:"id"`
	// State is received until the whole file is stored, then accepted, and
	// started once its workflow began.
	State      string `json:"state"`
	FileSize   int64  `json:"file_size"`
	FileSHA256 string `json:"file_sha256"`
	Offset     int64  `json:"committed_offset"`
	// Every piece holds at least MinPiece bytes, except the last one, and at
	// most MaxPiece.
	MinPiece int64 `json:"min_piece_bytes"`
	MaxPiece int64 `json:"max_piece_bytes"`
	// ExpiresAt is when the submission stops waiting for its file.
	ExpiresAt time.Time `json:"expires_at"`
}

// submissionTickets bounds how often one submission may begin again after
// pieces that did not add up to its file.
const submissionTickets = 5

func submissionUpload(sub *store.Submission, offset int64) *SubmissionUpload {
	if sub.State != "received" {
		offset = sub.FileSize
	}
	return &SubmissionUpload{ID: sub.ID, State: sub.State, FileSize: sub.FileSize, FileSHA256: sub.FileSHA256, Offset: offset, MinPiece: MinUploadChunk, MaxPiece: MaxUploadChunk, ExpiresAt: sub.FileDue()}
}

// waitingSubmission reads a submission, its open ticket if it has one, and
// how many it had. It refuses a submission that no longer can get a file.
func (s *Service) waitingSubmission(ctx context.Context, scope store.Scope, formID, id string) (f *store.Form, sub *store.Submission, ticket *store.UploadSession, all int, err error) {
	t, err := s.formTransaction(ctx, scope)
	if err != nil {
		return nil, nil, nil, 0, err
	}
	defer t.Tx.Rollback(ctx)
	if !store.ValidID(id) {
		return nil, nil, nil, 0, store.ErrSubmissionNotFound
	}
	// The ticket first: its end and the submission's acceptance are one step
	// of another request, so when it has ended, the submission read after it
	// says accepted. The other way round it could look as if nothing came.
	open, all, err := t.SubmissionUploads(ctx, id)
	if err != nil {
		return nil, nil, nil, 0, err
	}
	if f, sub, err = t.FormSubmission(ctx, formID, id, false); err != nil || sub.State != "received" {
		return f, sub, nil, 0, err
	}
	if err = t.SubmissionAcceptable(ctx, f, sub); err != nil {
		return nil, nil, nil, 0, err
	}
	if open == "" {
		return f, sub, nil, all, err
	}
	ticket, err = t.Upload(ctx, open)
	return f, sub, ticket, all, err
}

// SubmissionProgress answers where a sender has to go on. It changes nothing.
func (s *Service) SubmissionProgress(ctx context.Context, scope store.Scope, formID, id string) (*SubmissionUpload, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	_, sub, ticket, _, err := s.waitingSubmission(ctx, scope, formID, id)
	if err != nil {
		return nil, err
	}
	if ticket == nil || ticket.Expired {
		return submissionUpload(sub, 0), nil
	}
	return submissionUpload(sub, ticket.Offset), nil
}

// AppendSubmission adds a piece to a submission's file. The first one opens
// the ticket. A piece that arrived before answers with the state it led to.
func (s *Service) AppendSubmission(ctx context.Context, scope store.Scope, formID, id string, offset int64, p *Piece) (*SubmissionUpload, error) {
	defer p.Discard()
	f, sub, ticket, all, err := s.waitingSubmission(ctx, scope, formID, id)
	if err != nil {
		return nil, err
	}
	if sub.State != "received" {
		return submissionUpload(sub, 0), nil
	}
	if offset < 0 || p.Size < 1 || offset+p.Size > sub.FileSize || p.Size < MinUploadChunk && offset+p.Size != sub.FileSize {
		return nil, store.ErrFormFile
	}
	var open string
	switch {
	case ticket != nil:
		open = ticket.ID
	case offset != 0:
		return nil, store.ErrRevision // there is nothing yet that it could follow
	case all >= submissionTickets:
		return nil, store.ErrLimit
	default:
		// Two first pieces at once ask under the same key and get one ticket.
		made, err := s.createUpload(ctx, scope, fmt.Sprintf("submission-ticket-%s-%d", id, all), CreateUpload{Path: store.SubmissionPath(f, sub), Size: sub.FileSize, SHA256: sub.FileSHA256}, id)
		if err != nil {
			return nil, err
		}
		open = made.Upload.ID
	}
	key := "submission-piece-" + secure.Digest(fmt.Appendf(nil, "%s %d %d %s", open, offset, p.Size, p.SHA256))
	result, err := s.AppendPiece(ctx, scope, open, key, offset, p, false)
	if err != nil {
		return nil, err
	}
	return submissionUpload(sub, result.Upload.Offset), nil
}

// CompleteSubmission puts the pieces together and accepts the submission in
// the same transaction as its file.
func (s *Service) CompleteSubmission(ctx context.Context, scope store.Scope, formID, id string) (*store.Submission, error) {
	f, sub, ticket, _, err := s.waitingSubmission(ctx, scope, formID, id)
	if err != nil || sub.State != "received" {
		return sub, err
	}
	if ticket == nil {
		return nil, store.ErrRevision
	}
	path := store.SubmissionPath(f, sub)
	if _, err = s.completeUploadWith(ctx, scope, ticket.ID, "submission-complete-"+ticket.ID, func(ctx context.Context, t *store.Transaction, file *store.File) error {
		return t.AcceptSubmission(ctx, formID, id, file.ID, path)
	}); err != nil {
		if errors.Is(err, ErrIntegrity) {
			return nil, store.ErrFormFile
		}
		return nil, err
	}
	t, err := s.formTransaction(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	_, sub, err = t.FormSubmission(ctx, formID, id, false)
	return sub, err
}

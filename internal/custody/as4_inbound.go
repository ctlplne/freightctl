package custody

import (
	"bufio"
	"compress/gzip"
	"context"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/protectedfs"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/ctlplne/freightctl/internal/vpath"
)

// AS4 receive in custody terms: the attachment is streamed into one sealed
// object named after the message (so a resend or a crash-interrupted
// delivery can never leave a second copy), its SHA-256 must be the digest
// the sender signed before the object is sealed, and the file, its
// publication, the message record and the first signed receipt commit in
// one transaction. A resend of the same message gets a new signed receipt
// and nothing else.

// AS4Sign signs a receipt for the current transmission at database time.
type AS4Sign func(now time.Time, duplicate bool) (*store.AS4ReceiptRecord, []byte, error)

type AS4InboundReply struct {
	FileID    string
	Receipt   []byte
	Duplicate bool
}

type as4Acceptance struct {
	binding store.AS4InboundBinding
	actor   string
}

// ErrDecompression means an AS4-compressed payload whose signed bytes were
// genuine is not one well-formed gzip member, or unpacks to more than the
// file limit (ebMS EBMS:0303). Nothing is kept.
var ErrDecompression = errors.New("AS4 payload does not decompress within the file limit")

func validAS4InboundBinding(b store.AS4InboundBinding, actor string) bool {
	target, err := vpath.Canonical(b.Target)
	plain := b.Profile == store.AS4ReceiveProfile || b.Profile == store.AS4PullProfile
	profile := plain && b.Compression == "" && b.StoredSHA256 == "" ||
		b.Gzip() && b.Compression == secure.AS4Gzip && (b.StoredSHA256 == "" || digestPattern.MatchString(b.StoredSHA256))
	// A pulled message names its channel; a pushed one names none.
	if b.Pulled() != (b.MPC != "") || b.MPC != "" && !secure.ValidAS4Token(b.MPC) {
		return false
	}
	// An encrypted payload names its cipher and the decrypting certificate.
	if (b.Encryption == "") != (b.DecryptionPin == "") || b.Encryption != "" && (b.Encryption != "aes128-gcm" && b.Encryption != "aes256-gcm" ||
		!digestPattern.MatchString(b.DecryptionPin) || b.Pulled()) {
		return false
	}
	return err == nil && target == b.Target && target != "/" && !vpath.ControlPath(target) && store.ValidID(actor) &&
		profile && digestPattern.MatchString(b.PayloadSHA256) && b.Authority > 0
}

// storedSHA256 is the digest the stored file must have.
func storedSHA256(b store.AS4InboundBinding) string {
	if b.Gzip() {
		return b.StoredSHA256
	}
	return b.PayloadSHA256
}

func (a *as4Acceptance) authorize(ctx context.Context, t *store.Transaction, s *Service) error {
	if t.Root != "/" || t.Actor != a.actor || t.AuthorityRevision != a.binding.Authority || s.Disk.Identity() != a.binding.StorageID {
		return store.ErrUnauthorized
	}
	if err := t.ConnectionAuthorityFence(ctx); err != nil {
		return err
	}
	if err := t.Reauthorize(ctx); err != nil {
		return err
	}
	return t.LockAS4Inbound(ctx, a.binding.Key())
}

// AS4InboundSeen reports whether this message was already accepted. A
// different message under the same tracking number is a conflict.
func (s *Service) AS4InboundSeen(ctx context.Context, scope store.Scope, actor string, b store.AS4InboundBinding) (bool, error) {
	if !validAS4InboundBinding(b, actor) || s.Disk == nil {
		return false, ErrInput
	}
	t, err := s.DB.Begin(ctx, scope)
	if err != nil {
		return false, err
	}
	defer t.Tx.Rollback(ctx)
	if err = (&as4Acceptance{binding: b, actor: actor}).authorize(ctx, t, s); err != nil {
		return false, err
	}
	record, err := t.AS4Inbound(ctx, b.Key())
	if errors.Is(err, store.ErrNotFound) {
		return false, t.Tx.Commit(ctx)
	}
	if err != nil {
		return false, err
	}
	if !record.Binding.SameMessage(b) {
		return false, store.ErrConflict
	}
	return true, t.Tx.Commit(ctx)
}

// StageAS4Attachment streams the attachment into the message's own sealed
// object and returns its size and SHA-256. finish runs after the last byte
// and before sealing (it confirms the request ended cleanly). The bytes the
// sender signed must have the signed digest, or nothing is sealed. Under
// the gzip profile those signed bytes are one gzip member and the object
// holds what it unpacks to, at most bound bytes; under the plain profile
// the object holds the signed bytes themselves, at most bound. If an
// earlier attempt already sealed the object, the stream is still read in
// full and must produce the same size and digest.
func (s *Service) StageAS4Attachment(ctx context.Context, scope store.Scope, actor string, b store.AS4InboundBinding, bound int64, attachment io.Reader, finish func() error) (int64, string, error) {
	if !validAS4InboundBinding(b, actor) || b.StoredSHA256 != "" || s.Disk == nil || bound < 1 || bound > s.MaxFile {
		return 0, "", ErrInput
	}
	name := Name(scope.Tenant, scope.Partner, store.AS4InboundFileID(scope, b.Key()))
	copyChecked := func(w io.Writer) (int64, string, error) {
		signed := secure.NewDigest()
		stored := secure.NewDigest()
		var n int64
		var err error
		if b.Gzip() {
			n, err = gunzipAS4(io.MultiWriter(w, stored), io.TeeReader(attachment, signed), bound)
			if errors.Is(err, ErrDecompression) {
				// Genuine signed bytes that do not unpack are a
				// decompression failure; anything else is a forgery.
				if _, drainErr := io.Copy(signed, attachment); drainErr != nil {
					return n, "", drainErr
				}
				if hex.EncodeToString(signed.Sum(nil)) != b.PayloadSHA256 {
					return n, "", ErrIntegrity
				}
				return n, "", err
			}
		} else {
			n, err = io.Copy(io.MultiWriter(w, signed, stored), io.LimitReader(attachment, bound+1))
			if err == nil && n > bound {
				err = ErrCapacity
			}
		}
		if err != nil {
			return n, "", err
		}
		if err = finish(); err != nil {
			return n, "", err
		}
		if n < 1 || hex.EncodeToString(signed.Sum(nil)) != b.PayloadSHA256 {
			return n, "", ErrIntegrity
		}
		return n, hex.EncodeToString(stored.Sum(nil)), nil
	}
	check, release, err := s.DB.CustodyGenerationSlot(ctx)
	if err != nil {
		return 0, "", err
	}
	defer release()
	if err = s.Disk.Capacity(bound, s.MaxStored); err != nil {
		return 0, "", err
	}
	var size int64
	var digest string
	_, _, err = s.Disk.StageGenerated(ctx, name, bound, func(output io.Writer) error {
		if err := check(); err != nil {
			return err
		}
		n, d, err := copyChecked(output)
		size, digest = n, d
		return err
	})
	if !errors.Is(err, fs.ErrExist) {
		return size, digest, err
	}
	n, d, err := copyChecked(io.Discard)
	if err != nil {
		return n, "", err
	}
	existing, err := s.Disk.VerifiedContext(ctx, name, n, d)
	if err != nil {
		return n, "", err
	}
	defer existing.Close()
	if state, err := protectedfs.Protection(existing); err != nil || state != protectedfs.PrivateSealed {
		return n, "", ErrIntegrity
	}
	return n, d, nil
}

// gunzipAS4 writes what one gzip member unpacks to, refusing more than
// bound bytes (a small parcel that unwraps into a warehouse), a damaged
// member and anything after the member.
func gunzipAS4(w io.Writer, compressed io.Reader, bound int64) (int64, error) {
	source := &recordingReader{r: compressed}
	sink := &recordingWriter{w: w}
	buffered := bufio.NewReader(source)
	// Errors from the network or the disk are theirs; any other error is
	// the member's own damage.
	own := func(err error) error {
		if source.err != nil {
			return source.err
		}
		if sink.err != nil {
			return sink.err
		}
		return ErrDecompression
	}
	z, err := gzip.NewReader(buffered)
	if err != nil {
		return 0, own(err)
	}
	z.Multistream(false)
	// Write at most bound bytes (the staging file holds no more), then ask
	// for one more: if the member still has any, it is over the limit.
	n, err := io.Copy(sink, io.LimitReader(z, bound))
	if err != nil {
		return n, own(err)
	}
	var probe [1]byte
	if extra, err := z.Read(probe[:]); extra > 0 {
		return n, ErrDecompression
	} else if err != io.EOF {
		return n, own(err)
	}
	if err = z.Close(); err != nil {
		return n, own(err)
	}
	if _, err = buffered.ReadByte(); err != io.EOF {
		if err == nil {
			return n, ErrDecompression
		}
		return n, own(err)
	}
	return n, nil
}

type recordingReader struct {
	r   io.Reader
	err error
}

func (r *recordingReader) Read(p []byte) (int, error) {
	n, err := r.r.Read(p)
	if err != nil && err != io.EOF {
		r.err = err
	}
	return n, err
}

type recordingWriter struct {
	w   io.Writer
	err error
}

func (w *recordingWriter) Write(p []byte) (int, error) {
	n, err := w.w.Write(p)
	if err != nil {
		w.err = err
	}
	return n, err
}

// AcceptAS4 accepts the sealed attachment and answers with the first
// receipt. An exact earlier acceptance is reported as a duplicate, which
// the caller answers with AnswerAS4Duplicate.
func (s *Service) AcceptAS4(ctx context.Context, scope store.Scope, actor string, b store.AS4InboundBinding, size int64, sign AS4Sign) (*AS4InboundReply, error) {
	if !validAS4InboundBinding(b, actor) || !digestPattern.MatchString(storedSHA256(b)) || sign == nil || s.Disk == nil || size < 1 || size > s.MaxFile {
		return nil, ErrInput
	}
	file := store.File{ID: store.AS4InboundFileID(scope, b.Key()), Size: size, SHA256: storedSHA256(b)}
	data, err := s.Disk.VerifiedContext(ctx, Name(scope.Tenant, scope.Partner, file.ID), file.Size, file.SHA256)
	if err != nil {
		return nil, err
	}
	state, err := protectedfs.Protection(data)
	if closeErr := data.Close(); err == nil {
		err = closeErr
	}
	if err != nil || state != protectedfs.PrivateSealed {
		return nil, ErrIntegrity
	}
	mode := uint32(0600)
	target := UploadTarget{Path: b.Target, Mode: &mode, RequireAbsent: true}
	key := b.Key()
	reply := &AS4InboundReply{FileID: file.ID}
	bind := func(ctx context.Context, t *store.Transaction, f *store.File, held bool) error {
		if !held {
			if _, err := t.ApplyPathCommand(ctx, key, targetCommand(&target, f.ID), s.NamespaceMaxEntries); err != nil {
				return err
			}
		}
		record := &store.AS4Inbound{Binding: b, File: *f, Held: held}
		if err := t.SaveAS4Inbound(ctx, record); err != nil {
			return err
		}
		now, err := t.DatabaseTime(ctx)
		if err != nil {
			return err
		}
		receipt, body, err := sign(now, false)
		if err != nil {
			return err
		}
		if err = t.SaveAS4Receipt(ctx, record, receipt); err != nil {
			return err
		}
		reply.Receipt = body
		return nil
	}
	_, replayed, err := s.accept(ctx, scope, key, file.Size, file.SHA256, nil,
		acceptanceOptions{target: &target, sealed: &sealedAcceptance{id: file.ID, bind: bind}, as4: &as4Acceptance{binding: b, actor: actor}})
	if errors.Is(err, store.ErrExists) || (err == nil && replayed) {
		reply, err := s.AnswerAS4Duplicate(ctx, scope, actor, b, sign)
		if errors.Is(err, store.ErrNotFound) {
			// The path is taken by something that is not this message:
			// a resend cannot change that, so it is a conflict.
			return nil, store.ErrConflict
		}
		return reply, err
	}
	if err != nil {
		return nil, err
	}
	if reply.Receipt == nil {
		return nil, store.ErrState
	}
	return reply, nil
}

// AnswerAS4Duplicate signs and records another receipt for a resend of an
// accepted message. Nothing else changes: the receiver's promise is
// "delivered once, acknowledged every time".
func (s *Service) AnswerAS4Duplicate(ctx context.Context, scope store.Scope, actor string, b store.AS4InboundBinding, sign AS4Sign) (*AS4InboundReply, error) {
	if !validAS4InboundBinding(b, actor) || sign == nil || s.Disk == nil {
		return nil, ErrInput
	}
	t, err := s.DB.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	if err = (&as4Acceptance{binding: b, actor: actor}).authorize(ctx, t, s); err != nil {
		return nil, err
	}
	if err = t.Require("write"); err != nil {
		return nil, err
	}
	record, err := t.AS4Inbound(ctx, b.Key())
	if err != nil {
		return nil, err
	}
	if !record.Binding.SameMessage(b) {
		return nil, store.ErrConflict
	}
	now, err := t.DatabaseTime(ctx)
	if err != nil {
		return nil, err
	}
	receipt, body, err := sign(now, true)
	if err != nil {
		return nil, err
	}
	if err = t.SaveAS4Receipt(ctx, record, receipt); err != nil {
		return nil, err
	}
	if err = t.Reauthorize(ctx); err != nil {
		return nil, err
	}
	if err = t.Tx.Commit(ctx); err != nil {
		return nil, err
	}
	return &AS4InboundReply{FileID: record.File.ID, Receipt: body, Duplicate: true}, nil
}

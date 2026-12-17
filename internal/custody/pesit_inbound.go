package custody

import (
	"context"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"regexp"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/protectedfs"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/ctlplne/freightctl/internal/vpath"
)

// PeSIT receive in custody terms: a transfer's records stream into one
// sealed object named after its delivery note (requester, server, file
// name, transfer id, creation stamp), so a resent transfer can never leave
// a second copy. The file, its publication (or hold) and the PeSIT record
// commit in one transaction before the requester hears "received".

type pesitAcceptance struct {
	binding store.PeSITInboundBinding
	actor   string
}

var (
	pesitText = regexp.MustCompile(`^[!-~]([ -~]*[!-~])?$`)
	pesitName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,75}$`)
	pesitPath = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*(/[A-Za-z0-9][A-Za-z0-9._-]*)*$`)
)

func validPeSITInboundBinding(b store.PeSITInboundBinding, actor string) bool {
	target, err := vpath.Canonical(b.Target)
	id := func(s string) bool { return len(s) <= 24 && pesitText.MatchString(s) }
	return err == nil && target == b.Target && target != "/" && !vpath.ControlPath(target) && store.ValidID(actor) &&
		(b.Profile == store.PeSITReceiveProfile && pesitName.MatchString(b.FileName) ||
			b.Profile == store.PeSITPullProfile && len(b.FileName) <= 76 && pesitPath.MatchString(b.FileName)) &&
		id(b.ServerID) && id(b.RequesterID) && b.ServerID != b.RequesterID && b.FileType >= 0 && b.FileType <= 65535 &&
		b.TransferID >= 1 && b.TransferID <= 1<<24-1 && (b.Created == "" || len(b.Created) == 12 && digitsOnly(b.Created)) &&
		b.DataCode == 2 && (b.ArticleFormat == "fixed" || b.ArticleFormat == "variable") &&
		b.ArticleLength >= 1 && b.ArticleLength <= 65535 && b.Authority > 0
}

func digitsOnly(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func (a *pesitAcceptance) authorize(ctx context.Context, t *store.Transaction, s *Service) error {
	if t.Root != "/" || t.Actor != a.actor || t.AuthorityRevision != a.binding.Authority || s.Disk.Identity() != a.binding.StorageID {
		return store.ErrUnauthorized
	}
	if err := t.ConnectionAuthorityFence(ctx); err != nil {
		return err
	}
	if err := t.Reauthorize(ctx); err != nil {
		return err
	}
	return t.LockPeSITInbound(ctx, a.binding.Key())
}

// PeSITInboundSeen reports whether this transfer was already accepted. A
// different announcement under the same delivery note, or a new transfer
// whose name is already taken, is a conflict.
func (s *Service) PeSITInboundSeen(ctx context.Context, scope store.Scope, actor string, b store.PeSITInboundBinding) (bool, error) {
	if !validPeSITInboundBinding(b, actor) || s.Disk == nil {
		return false, ErrInput
	}
	t, err := s.DB.Begin(ctx, scope)
	if err != nil {
		return false, err
	}
	defer t.Tx.Rollback(ctx)
	if err = (&pesitAcceptance{binding: b, actor: actor}).authorize(ctx, t, s); err != nil {
		return false, err
	}
	record, err := t.PeSITInbound(ctx, b.Key())
	if errors.Is(err, store.ErrNotFound) {
		// A new transfer: its name must still be free, so a file that
		// cannot be published is refused before any byte travels.
		// Acceptance checks again under the same lock.
		if _, err = t.Entry(ctx, b.Target); err == nil {
			return false, store.ErrConflict
		} else if !errors.Is(err, store.ErrNotFound) {
			return false, err
		}
		return false, t.Tx.Commit(ctx)
	}
	if err != nil {
		return false, err
	}
	if !record.Binding.SameFile(b) {
		return false, store.ErrConflict
	}
	return true, t.Tx.Commit(ctx)
}

// PeSITStaged is what arrived: the byte count and their SHA-256.
type PeSITStaged struct {
	Size   int64
	SHA256 string
}

// StagePeSITFile streams a transfer's records (concatenated) into its own
// sealed object. More than bound bytes is ErrCapacity. If an earlier
// attempt already sealed the object, this one must carry exactly the same
// bytes (ErrIntegrity otherwise).
func (s *Service) StagePeSITFile(ctx context.Context, scope store.Scope, actor string, b store.PeSITInboundBinding, bound int64, data io.Reader) (*PeSITStaged, error) {
	if !validPeSITInboundBinding(b, actor) || b.PayloadSHA256 != "" || b.Articles != 0 || s.Disk == nil || bound < 1 || bound > s.MaxFile {
		return nil, ErrInput
	}
	name := Name(scope.Tenant, scope.Partner, store.PeSITInboundFileID(scope, b.Key()))
	copyCounted := func(w io.Writer) (*PeSITStaged, error) {
		digest := secure.NewDigest()
		n, err := io.Copy(io.MultiWriter(w, digest), io.LimitReader(data, bound+1))
		if err == nil && n > bound {
			err = ErrCapacity
		}
		if err != nil {
			return nil, err
		}
		if n < 1 {
			return nil, ErrInput
		}
		return &PeSITStaged{Size: n, SHA256: hex.EncodeToString(digest.Sum(nil))}, nil
	}
	check, release, err := s.DB.CustodyGenerationSlot(ctx)
	if err != nil {
		return nil, err
	}
	defer release()
	if err = s.Disk.Capacity(bound, s.MaxStored); err != nil {
		return nil, err
	}
	var staged *PeSITStaged
	_, _, err = s.Disk.StageGenerated(ctx, name, bound, func(output io.Writer) error {
		if err := check(); err != nil {
			return err
		}
		var err error
		staged, err = copyCounted(output)
		return err
	})
	if !errors.Is(err, fs.ErrExist) {
		return staged, err
	}
	if staged, err = copyCounted(io.Discard); err != nil {
		return nil, err
	}
	existing, err := s.Disk.VerifiedContext(ctx, name, staged.Size, staged.SHA256)
	if err != nil {
		return nil, err
	}
	defer existing.Close()
	if state, err := protectedfs.Protection(existing); err != nil || state != protectedfs.PrivateSealed {
		return nil, ErrIntegrity
	}
	return staged, nil
}

// AcceptPeSIT accepts the sealed transfer: file, publication (or hold) and
// PeSIT record in one transaction. It reports whether it had already been
// accepted (a resend after a lost acknowledgement).
func (s *Service) AcceptPeSIT(ctx context.Context, scope store.Scope, actor string, b store.PeSITInboundBinding, size int64) (string, bool, error) {
	if !validPeSITInboundBinding(b, actor) || !digestPattern.MatchString(b.PayloadSHA256) || s.Disk == nil || size < 1 || size > s.MaxFile ||
		b.Articles < 1 || b.Articles > size {
		return "", false, ErrInput
	}
	file := store.File{ID: store.PeSITInboundFileID(scope, b.Key()), Size: size, SHA256: b.PayloadSHA256}
	data, err := s.Disk.VerifiedContext(ctx, Name(scope.Tenant, scope.Partner, file.ID), file.Size, file.SHA256)
	if err != nil {
		return "", false, err
	}
	state, err := protectedfs.Protection(data)
	if closeErr := data.Close(); err == nil {
		err = closeErr
	}
	if err != nil || state != protectedfs.PrivateSealed {
		return "", false, ErrIntegrity
	}
	mode := uint32(0600)
	target := UploadTarget{Path: b.Target, Mode: &mode, RequireAbsent: true}
	key := b.Key()
	bind := func(ctx context.Context, t *store.Transaction, f *store.File, held bool) error {
		if !held {
			if _, err := t.ApplyPathCommand(ctx, key, targetCommand(&target, f.ID), s.NamespaceMaxEntries); err != nil {
				return err
			}
		}
		return t.SavePeSITInbound(ctx, &store.PeSITInbound{Binding: b, File: *f, Held: held})
	}
	_, replayed, err := s.accept(ctx, scope, key, file.Size, file.SHA256, nil,
		acceptanceOptions{target: &target, sealed: &sealedAcceptance{id: file.ID, bind: bind}, pesit: &pesitAcceptance{binding: b, actor: actor}})
	if errors.Is(err, store.ErrExists) || (err == nil && replayed) {
		seen, err := s.PeSITInboundSeen(ctx, scope, actor, b)
		if err == nil && !seen {
			// The path is taken by something that is not this transfer.
			err = store.ErrConflict
		}
		return file.ID, true, err
	}
	return file.ID, false, err
}

// RecordPeSITCollection records, with its event, that a partner read
// exactly this published file revision (its end-of-transfer counts
// matched), before it is told the read is complete.
func (s *Service) RecordPeSITCollection(ctx context.Context, scope store.Scope, c store.PeSITCollection) error {
	path, err := vpath.Canonical(c.Path)
	if err != nil || path != c.Path || c.Profile != store.PeSITServeReadProfile || !pesitName.MatchString(c.FileName) ||
		!store.ValidID(c.FileID) || c.SizeBytes < 1 || c.Records < 1 || c.Records > c.SizeBytes || !digestPattern.MatchString(c.SHA256) {
		return ErrInput
	}
	t, err := s.DB.Begin(ctx, scope)
	if err != nil {
		return err
	}
	defer t.Tx.Rollback(ctx)
	if err = t.ConnectionAuthorityFence(ctx); err != nil {
		return err
	}
	if err = t.Reauthorize(ctx); err != nil {
		return err
	}
	if err = t.Require("read"); err != nil {
		return err
	}
	if err = t.SavePeSITCollection(ctx, &c); err != nil {
		return err
	}
	return t.Tx.Commit(ctx)
}

// RecordPeSITMessage records a partner's message with its event before
// the partner hears ACK(MSG) 0. A message recorded before (the same key)
// is not recorded twice.
func (s *Service) RecordPeSITMessage(ctx context.Context, scope store.Scope, m store.PeSITMessage) (bool, error) {
	if m.Profile != store.PeSITMessageProfile || !digestPattern.MatchString(m.TextSHA256) || len(m.Text) > 2048 || m.TextBytes < 0 {
		return false, ErrInput
	}
	t, err := s.DB.Begin(ctx, scope)
	if err != nil {
		return false, err
	}
	defer t.Tx.Rollback(ctx)
	if err = t.ConnectionAuthorityFence(ctx); err != nil {
		return false, err
	}
	if err = t.Reauthorize(ctx); err != nil {
		return false, err
	}
	if err = t.Require("write"); err != nil {
		return false, err
	}
	seen, err := t.SavePeSITMessage(ctx, &m)
	if err != nil {
		return false, err
	}
	return seen, t.Tx.Commit(ctx)
}

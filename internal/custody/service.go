package custody

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"regexp"
	"strings"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/portability"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/ctlplne/freightctl/internal/vpath"
)

var digestPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)
var keyPattern = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)
var ErrInput = errors.New("invalid upload length, digest or idempotency key")

// Acceptance describes what the original upload committed, not a later check
// verdict. A replay retains this meaning even after the file is released.
func Acceptance(file *store.File) string {
	if _, controlled := store.IntakePolicyHash(file.Policy); controlled {
		return "durable-held-pending-checks-and-release"
	}
	return "durable-local-integrity-only"
}

type Service struct {
	DB                 *store.Store
	Disk               *Disk
	MaxFile, MaxStored int64
	// ReconcileMaxBytes is how much a storage check reads to verify SHA-256;
	// zero means 64 MiB. ReconcileTimeout ends a check that takes longer;
	// zero means what a web request allows.
	ReconcileMaxBytes     int64
	ReconcileTimeout      time.Duration
	UploadCheckpointBytes int
	// UploadExpiry is how long a new resumable upload may stay unfinished;
	// zero means DefaultUploadExpiry.
	UploadExpiry        time.Duration
	NamespaceMaxEntries int
	Exchanges           ExchangeSettings
}

// StorageTurn waits, on storage without file locks, until nobody else stores
// anything, and keeps it that way until t ends: only that keeps the quota
// there. Everywhere else the tally does, and nobody waits for anybody.
func (s *Service) StorageTurn(ctx context.Context, t *store.Transaction) error {
	if s.Disk.Tallied() {
		return nil
	}
	return t.CustodyLock(ctx)
}

// storageTurn is the same around a step outside any transaction.
func (s *Service) storageTurn(ctx context.Context) (done func(), err error) {
	if s.Disk.Tallied() {
		return func() {}, nil
	}
	return s.DB.CustodyLock(ctx)
}

func (s *Service) Accept(ctx context.Context, scope store.Scope, key string, size int64, digest string, body io.Reader) (*store.File, bool, error) {
	return s.accept(ctx, scope, key, size, digest, body, acceptanceOptions{})
}

type acceptanceOptions struct {
	target     *UploadTarget
	sealed     *sealedAcceptance
	copySource *receivedCopy
	recovery   *portability.RecoverySource
	as2        *as2Acceptance
	as4        *as4Acceptance
	oftp       *oftpAcceptance
	pesit      *pesitAcceptance
	// bind records what a new file belongs to in the transaction that
	// accepts it, so there is never one without the other. It runs last,
	// once the file is at its place or held.
	bind func(ctx context.Context, t *store.Transaction, f *store.File) error
}

// accept stores size bytes of body as a new file, once per key and meaning.
//
// Bytes that may come from a slow line are received before any lock is
// taken: admitBody checks that the upload may start and reserves its room,
// the bytes arrive with neither a transaction nor a lock held, and
// commitAcceptance checks everything again and records the file. So a slow
// sender costs only itself. A sealed object is on the disk already, and a
// received copy or an AS2 payload comes from local storage or memory under
// its own checks, so those keep the single transaction.
func (s *Service) accept(ctx context.Context, scope store.Scope, key string, size int64, digest string, body io.Reader, options acceptanceOptions) (*store.File, bool, error) {
	if size < 0 || size > s.MaxFile || !digestPattern.MatchString(digest) || !keyPattern.MatchString(key) {
		return nil, false, ErrInput
	}
	if options.sealed != nil || options.copySource != nil || options.as2 != nil || size <= smallBody && inMemory(body) {
		return s.commitAcceptance(ctx, scope, key, size, digest, body, options, nil)
	}
	in, prior, err := s.admitBody(ctx, scope, key, size, digest, options)
	if err != nil || prior != nil {
		return prior, prior != nil, err
	}
	if in == nil {
		data := make([]byte, size+1)
		n, err := io.ReadFull(contextReader{ctx: ctx, reader: body}, data)
		if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
			return nil, false, err
		}
		if int64(n) != size {
			return nil, false, ErrIntegrity
		}
		return s.commitAcceptance(ctx, scope, key, size, digest, bytes.NewReader(data[:size]), options, nil)
	}
	defer in.discard()
	if err = in.receive(contextReader{ctx: ctx, reader: body}, size, digest); err != nil {
		return nil, false, err
	}
	return s.commitAcceptance(ctx, scope, key, size, digest, nil, options, in)
}

// smallBody is the most of a file that is received in memory rather than in
// a reserved place on the disk: cheaper for the many small files, and the
// number of requests at once bounds the memory.
const smallBody = 256 << 10

func inMemory(body io.Reader) bool {
	switch body.(type) {
	case *bytes.Reader, *bytes.Buffer, *strings.Reader:
		return true
	}
	return false
}

// admitBody decides, before any of its bytes are read, whether an upload may
// start: who is asking, whether this very request was accepted already,
// whether its destination allows it, and whether the quota has room, which
// it then reserves; a small body, received in memory, takes its room only
// when it is stored. Its answers are only advice; commitAcceptance decides
// again once the bytes have arrived.
func (s *Service) admitBody(ctx context.Context, scope store.Scope, key string, size int64, digest string, options acceptanceOptions) (*incoming, *store.File, error) {
	if options.target != nil {
		// The target's conditions are filled in as they are met; the final
		// check must start from the caller's own.
		target := *options.target
		options.target = &target
	}
	t, err := s.DB.Begin(ctx, scope)
	if err != nil {
		return nil, nil, err
	}
	defer t.Tx.Rollback(ctx)
	_, prior, err := s.admission(ctx, t, key, size, digest, options)
	if err != nil {
		return nil, nil, err
	}
	if prior != nil {
		file, _, err := s.replayAcceptance(ctx, t, prior, options)
		return nil, file, err
	}
	if err = s.admitTarget(ctx, t, key, options.target); err != nil || size <= smallBody {
		return nil, nil, err
	}
	if err = s.StorageTurn(ctx, t); err != nil {
		return nil, nil, err
	}
	in, err := s.Disk.reserve(Name(scope.Tenant, scope.Partner, secure.NewID()), size, s.MaxStored)
	return in, nil, err
}

// commitAcceptance records one file in one transaction, with every check
// made in it. in holds bytes received before it, or is nil when the bytes
// are staged here.
func (s *Service) commitAcceptance(ctx context.Context, scope store.Scope, key string, size int64, digest string, body io.Reader, options acceptanceOptions, in *incoming) (*store.File, bool, error) {
	target, sealed, copySource, recovery, inbound := options.target, options.sealed, options.copySource, options.recovery, options.as2
	t, err := s.DB.Begin(ctx, scope)
	if err != nil {
		return nil, false, err
	}
	defer t.Tx.Rollback(ctx)
	meaning, prior, err := s.admission(ctx, t, key, size, digest, options)
	if err != nil {
		return nil, false, err
	}
	if prior != nil {
		return s.replayAcceptance(ctx, t, prior, options)
	}
	if copySource != nil {
		// Its source locks come before the target's folder lock.
		reader, openErr := copySource.open(ctx, t, s)
		if openErr != nil {
			return nil, false, openErr
		}
		defer reader.Close()
		body = reader
	}
	if err = s.admitTarget(ctx, t, key, target); err != nil {
		return nil, false, err
	}
	if err = s.StorageTurn(ctx, t); err != nil {
		return nil, false, err
	}
	if inbound != nil {
		if err = inbound.checkReceiveWindow(ctx, t); err != nil {
			return nil, false, err
		}
	}
	f := &store.File{ID: secure.NewID(), Size: size, SHA256: digest, Policy: "integrity-only-v1"}
	if in != nil {
		f.ID = in.object() // its room was reserved before its bytes arrived
	} else if sealed != nil {
		f.ID = sealed.id // and these bytes count toward the quota already
		if err = s.Disk.Capacity(Name(scope.Tenant, scope.Partner, f.ID), 0, s.MaxStored); err != nil {
			return nil, false, err
		}
	}
	if err = t.ConfigureIntakeFile(ctx, f); err != nil {
		return nil, false, err
	}
	if in != nil {
		err = in.publish(size, digest)
	} else if sealed == nil {
		err = s.Disk.Stage(Name(scope.Tenant, scope.Partner, f.ID), body, size, digest, s.MaxStored)
	}
	if err != nil {
		return nil, false, err
	}
	// Once synced, retain bytes even if SQL commit is uncertain. A retry reconciles by request key.
	if copySource != nil {
		err = t.AcceptExchangeCopy(ctx, key, meaning, f, s.Disk.Identity(), copySource.request.ExchangeCopyOrigin)
	} else if inbound != nil {
		err = t.AcceptAS2File(ctx, key, meaning, f, inbound.binding)
	} else if options.as4 != nil {
		err = t.AcceptAS4File(ctx, key, meaning, f, options.as4.binding)
	} else if options.oftp != nil {
		err = t.AcceptOFTPFile(ctx, key, meaning, f, options.oftp.binding)
	} else if options.pesit != nil {
		err = t.AcceptPeSITFile(ctx, key, meaning, f, options.pesit.binding)
	} else {
		err = t.Accept(ctx, key, meaning, f)
	}
	if err != nil {
		return nil, false, err
	}
	var command *store.PathCommand
	if target != nil {
		value := targetCommand(target, f.ID)
		command = &value
	}
	held, err := t.BindIntake(ctx, f, s.Disk.Identity(), command)
	if err != nil {
		return nil, false, err
	}
	if target != nil && !held && sealed == nil {
		if _, err = t.ApplyPathCommand(ctx, key, targetCommand(target, f.ID), s.NamespaceMaxEntries); err != nil {
			return nil, false, err
		}
	}
	if sealed != nil {
		if err = sealed.bind(ctx, t, f, held); err != nil {
			return nil, false, err
		}
	}
	if inbound != nil {
		if err = inbound.finish(ctx, t, s, f, held); err != nil {
			return nil, false, err
		}
	}
	if options.bind != nil {
		if err = options.bind(ctx, t, f); err != nil {
			return nil, false, err
		}
	}
	if recovery != nil {
		_, err = t.Append(ctx, "PortableFileRecovered", f.ID, struct {
			Source portability.RecoverySource `json:"source"`
			Held   bool                       `json:"held"`
		}{Source: *recovery, Held: held})
		if err != nil {
			return nil, false, err
		}
	}
	if err = t.Reauthorize(ctx); err != nil {
		return nil, false, err
	}
	if inbound != nil {
		if err = inbound.checkReceiveWindow(ctx, t); err != nil {
			return nil, false, err
		}
	}
	if copySource != nil {
		if err = copySource.check(ctx, t, s); err != nil {
			return nil, false, err
		}
	}
	if in != nil {
		in.keep() // a commit whose answer is lost may still have happened
	}
	return f, false, t.Tx.Commit(ctx)
}

// admission makes the checks every acceptance needs before its bytes matter
// and finds the receipt of an identical earlier request.
func (s *Service) admission(ctx context.Context, t *store.Transaction, key string, size int64, digest string, options acceptanceOptions) (string, *store.File, error) {
	target, copySource, recovery, inbound := options.target, options.copySource, options.recovery, options.as2
	if err := t.Require("write"); err != nil {
		return "", nil, err
	}
	if target == nil && t.Root != "/" {
		return "", nil, store.ErrForbidden
	}
	if inbound != nil {
		if err := inbound.authorize(ctx, t, s, false); err != nil {
			return "", nil, err
		}
	}
	if options.as4 != nil {
		if err := options.as4.authorize(ctx, t, s); err != nil {
			return "", nil, err
		}
	}
	if options.oftp != nil {
		if err := options.oftp.authorize(ctx, t, s); err != nil {
			return "", nil, err
		}
	}
	if options.pesit != nil {
		if err := options.pesit.authorize(ctx, t, s); err != nil {
			return "", nil, err
		}
	}
	meaning := store.Meaning(size, digest)
	if target != nil {
		actual, err := vpath.Resolve(t.Root, target.Path)
		if err != nil {
			return "", nil, err
		}
		if target.Mode != nil && *target.Mode > 0777 {
			return "", nil, ErrInput
		}
		meaning = pathMeaning(size, digest, actual, target)
	}
	if copySource != nil {
		meaning = store.ExchangeCopyMeaning(copySource.request, meaning)
	}
	if recovery != nil {
		meaning = recovery.BindMeaning(meaning)
	}
	if inbound != nil {
		meaning = inbound.binding.BindMeaning(meaning)
	}
	if options.as4 != nil {
		meaning = options.as4.binding.BindMeaning(meaning)
	}
	if options.oftp != nil {
		meaning = options.oftp.binding.BindMeaning(meaning)
	}
	if options.pesit != nil {
		meaning = options.pesit.binding.BindMeaning(meaning)
	}
	prior, err := t.Replay(ctx, key, meaning)
	if err != nil {
		return "", nil, err
	}
	if target != nil && (target.RequireAbsent || target.MatchFile != nil) {
		// Preserve the ordinary idempotency-before-namespace lock order. Read
		// replay metadata first,but evaluate HTTP's condition before returning
		// a receipt or staging bytes,under the same lock as publication.
		if _, err = prepareTarget(ctx, t, target); err != nil {
			if target.RequireAbsent && errors.Is(err, store.ErrRevision) {
				return "", nil, store.ErrExists
			}
			return "", nil, err
		}
	}
	if prior != nil {
		return meaning, prior, nil
	}
	if inbound != nil && inbound.binding.CallbackRoute != "" {
		if err = t.CheckAS2InboundCallbackCapacity(ctx); err != nil {
			return "", nil, err
		}
	}
	if recovery != nil {
		// A backup must not quietly undo a retention deletion: restoring the
		// very revision whose bytes this partner deleted is refused. A
		// receipt recorded before the deletion still replays above.
		if err = t.RefuseDeletedRecovery(ctx, recovery.Tenant, recovery.Partner, recovery.Revision.ID); err != nil {
			return "", nil, err
		}
	}
	return meaning, nil, nil
}

// replayAcceptance answers a repeated request with its original file, if the
// caller may still write and see it.
func (s *Service) replayAcceptance(ctx context.Context, t *store.Transaction, prior *store.File, options acceptanceOptions) (*store.File, bool, error) {
	if options.sealed != nil && prior.ID != options.sealed.id {
		return nil, false, store.ErrConflict
	}
	if err := t.Reauthorize(ctx); err != nil {
		return nil, false, err
	}
	if err := t.Require("write"); err != nil {
		return nil, false, err
	}
	if err := t.FileReceiptAccessible(ctx, prior.ID); err != nil {
		return nil, false, err
	}
	if inbound := options.as2; inbound != nil {
		if err := inbound.recover(ctx, t, s, prior); err != nil {
			return nil, false, err
		}
		if err := inbound.checkReceiveWindow(ctx, t); err != nil {
			return nil, false, err
		}
	}
	return prior, true, t.Tx.Commit(ctx)
}

// admitTarget checks that a new file may go where the request says.
func (s *Service) admitTarget(ctx context.Context, t *store.Transaction, key string, target *UploadTarget) error {
	if target == nil {
		return nil
	}
	var used bool
	if err := t.Tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM namespace_commands WHERE actor_id=$1 AND request_key=$2)`, t.Actor, key).Scan(&used); err != nil {
		return err
	}
	if used {
		return store.ErrConflict
	}
	_, err := prepareTarget(ctx, t, target)
	return err
}

func (s *Service) Download(ctx context.Context, scope store.Scope, id string) (*store.File, *os.File, error) {
	if !store.ValidID(id) {
		return nil, nil, store.ErrNotFound
	}
	t, err := s.DB.Begin(ctx, scope)
	if err != nil {
		return nil, nil, err
	}
	defer t.Tx.Rollback(ctx)
	f, data, err := s.openAuthorized(ctx, t, id)
	if err != nil {
		return nil, nil, err
	}
	if err = t.Tx.Commit(ctx); err != nil {
		data.Close()
		return nil, nil, err
	}
	return f, data, nil
}

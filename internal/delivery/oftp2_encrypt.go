package delivery

import (
	"context"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/store"
)

// oftp2EnvelopeOverhead bounds what encryption adds around the inner
// layers (the recipient block and at most 16 octets of padding) plus what
// signing adds (signature and certificate); migration 130 checks the same
// bound.
const oftp2EnvelopeOverhead = 256 << 10

// seal makes the prepared envelope the virtual file every attempt sends:
// its octets come from the sealed custody object, never from a fresh
// encryption, and the signed EERP must carry the suite's hash of them.
func (t *oftp2Trust) seal(sealed *os.File, p *store.OFTP2PreparedFile, suite int) error {
	h, sum := secure.OFTPFileHash(suite), secure.NewDigest()
	n, err := io.Copy(io.MultiWriter(h, sum), io.NewSectionReader(sealed, 0, p.Size))
	if err != nil {
		return err
	}
	if n != p.Size || hex.EncodeToString(sum.Sum(nil)) != p.SHA256 {
		return store.ErrState
	}
	t.envelope = func(io.Reader) io.ReadCloser { return io.NopCloser(io.NewSectionReader(sealed, 0, p.Size)) }
	t.envelopeSize, t.envelopeSHA256, t.fileHash, t.encryptedFile = p.Size, p.SHA256, h.Sum(nil), true
	return nil
}

// prepareOFTP2Envelope seals an encrypted virtual file once per delivery,
// before any connection: the inner layers (the accepted octets, signed
// and/or compressed when the contract says so) encrypted to the partner's
// pinned certificate as CMS EnvelopedData, staged as its own custody object
// and recorded with its event under the live lease. A later attempt or
// reconciliation reuses it; nothing is encrypted twice. The returned file
// is the verified envelope.
func (s *Service) prepareOFTP2Envelope(ctx context.Context, scope store.Scope, d *store.Delivery, spec *Definition, trust *oftp2Trust,
	source io.ReaderAt, check func() error) (*os.File, *store.OFTP2PreparedFile, error) {
	o := spec.OFTP2
	prepared, err := s.oftp2Prepared(ctx, scope, d.ID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return nil, nil, err
	}
	if prepared == nil {
		certificate, cerr := secure.ReadOFTPCertificate(o.FileEncryptionCertificate, o.ReceiverContract.EncryptedTo)
		if cerr != nil {
			return nil, nil, cerr
		}
		_, release, err := s.Custody.DB.CustodyGenerationSlot(ctx)
		if err != nil {
			return nil, nil, err
		}
		defer release()
		inner, innerSize := io.Reader(io.NewSectionReader(source, 0, spec.Source.Size)), spec.Source.Size
		if trust.envelope != nil {
			envelope := trust.envelope(inner)
			defer envelope.Close()
			inner, innerSize = envelope, trust.envelopeSize
		}
		maximum := innerSize + oftp2EnvelopeOverhead
		if err = s.Custody.Disk.Capacity(maximum, s.Custody.MaxStored); err != nil {
			return nil, nil, err
		}
		prepared = &store.OFTP2PreparedFile{DeliveryID: d.ID, ObjectID: secure.NewID(), StorageID: spec.StorageID, SourceID: spec.Source.ID,
			SourceSHA256: spec.Source.SHA256, DefinitionHash: d.DefinitionHash, RecipientPin: o.ReceiverContract.EncryptedTo, Fence: d.Fence, Owner: d.LeaseOwner}
		processing, cancel := context.WithTimeout(ctx, 10*time.Minute)
		defer cancel()
		prepared.Size, prepared.SHA256, err = s.Custody.Disk.StageGenerated(processing, custody.Name(scope.Tenant, scope.Partner, prepared.ObjectID), maximum,
			func(out io.Writer) error {
				_, err := secure.SealCMSEnveloped(out, encryptionReader{ctx: processing, source: inner, check: check}, innerSize, o.CipherSuite, certificate, o.ReceiverContract.EncryptedTo, time.Now())
				return err
			})
		if err != nil {
			return nil, nil, err
		}
		if err = check(); err != nil {
			return nil, nil, err
		}
		record, current, original, err := s.begin(ctx, scope, d.ID, true)
		if err != nil {
			return nil, nil, err
		}
		defer record.Tx.Rollback(context.Background())
		if current.DefinitionHash != d.DefinitionHash || current.State != "staging" || current.LeaseOwner != d.LeaseOwner || current.Fence != d.Fence ||
			original.OFTP2 == nil || original.OFTP2.ReceiverContract != o.ReceiverContract {
			return nil, nil, store.ErrRevision
		}
		if err = record.CheckExecutionBinding(ctx, original.Binding); err != nil {
			return nil, nil, err
		}
		if err = record.CheckOutboundDispatch(ctx, d.ID); err != nil {
			return nil, nil, err
		}
		if err = record.SaveOFTP2PreparedFile(ctx, prepared); err != nil {
			return nil, nil, err
		}
		if err = record.Reauthorize(ctx); err != nil {
			return nil, nil, err
		}
		if err = record.Tx.Commit(ctx); err != nil {
			return nil, nil, err
		}
	}
	sealed, err := s.openOFTP2Prepared(ctx, scope, d, spec, prepared)
	return sealed, prepared, err
}

func (s *Service) oftp2Prepared(ctx context.Context, scope store.Scope, id string) (*store.OFTP2PreparedFile, error) {
	t, err := s.Custody.DB.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(context.Background())
	return t.OFTP2PreparedFile(ctx, id)
}

// openOFTP2Prepared opens the sealed envelope after checking it belongs to
// exactly this delivery, file and contract.
func (s *Service) openOFTP2Prepared(ctx context.Context, scope store.Scope, d *store.Delivery, spec *Definition, p *store.OFTP2PreparedFile) (*os.File, error) {
	if p.DeliveryID != d.ID || p.DefinitionHash != d.DefinitionHash || p.SourceID != spec.Source.ID || p.SourceSHA256 != spec.Source.SHA256 ||
		p.StorageID != spec.StorageID || p.RecipientPin != spec.OFTP2.ReceiverContract.EncryptedTo || p.Size < 1 {
		return nil, store.ErrState
	}
	return s.Custody.Disk.VerifiedContext(ctx, custody.Name(scope.Tenant, scope.Partner, p.ObjectID), p.Size, p.SHA256)
}

package custody

import (
	"context"
	"encoding/hex"
	"errors"
	"hash"
	"io"
	"io/fs"
	"regexp"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/protectedfs"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/ctlplne/freightctl/internal/vpath"
)

// OFTP2 receive in custody terms: a virtual file's octets stream into one
// sealed object named after its delivery note (originator, destination,
// dataset name, date and time), so a retried transmission can never leave
// a second copy. The file, its publication and the OFTP record commit in
// one transaction before the partner hears "received" (EFPA). The
// end-to-end response is owed from then on and is recorded once the
// partner acknowledges it.

type oftpAcceptance struct {
	binding store.OFTPInboundBinding
	actor   string
}

var oftpString = regexp.MustCompile(`^[A-Z0-9/.&()-]{1,26}$`)

func validOFTPInboundBinding(b store.OFTPInboundBinding, actor string) bool {
	target, err := vpath.Canonical(b.Target)
	code := func(s string) bool { return len(s) <= 25 && oftpString.MatchString(s) }
	signed := b.SignedEERP && secure.OFTPFileHash(b.CipherSuite) != nil && digestPattern.MatchString(b.EERPPin) ||
		!b.SignedEERP && b.EERPPin == "" && b.FileHash == ""
	return err == nil && target == b.Target && target != "/" && !vpath.ControlPath(target) && store.ValidID(actor) &&
		(b.Profile == store.OFTPReceiveProfile && b.Compression == "" && b.Security == "" && b.SignerPin == "" && b.DecryptionPin == "" && b.TransmittedSize == 0 && b.TransmittedSHA256 == "" ||
			b.Profile == store.OFTPReceiveCompressedProfile && b.Compression == store.OFTPCompressionCMSZlib && b.Security == "" && b.SignerPin == "" && b.DecryptionPin == "" ||
			b.Profile == store.OFTPReceiveSignedProfile && b.Compression == "" && b.Security == store.OFTPSecurityCMSSigned && digestPattern.MatchString(b.SignerPin) && b.DecryptionPin == "" ||
			b.Profile == store.OFTPReceiveEncryptedProfile && b.Compression == "" && b.Security == store.OFTPSecurityCMSEncrypted && b.SignerPin == "" && digestPattern.MatchString(b.DecryptionPin) ||
			b.Profile == store.OFTPReceiveLayeredProfile && validOFTPLayers(b)) &&
		code(b.StationCode) && code(b.PartnerCode) && b.StationCode != b.PartnerCode &&
		(b.Originator == b.PartnerCode) != b.Routed && code(b.Originator) && b.Originator != b.StationCode && b.Destination == b.StationCode && oftpString.MatchString(b.Dataset) &&
		len(b.Date) == 8 && len(b.Time) == 10 && (b.Format == "U" || b.Format == "T") == (b.RecordLength == 0) &&
		(b.Format == "U" || b.Format == "T" || (b.Format == "F" || b.Format == "V") && b.RecordLength >= 1 && b.RecordLength <= 65535) && len(b.Description) <= 999 &&
		(b.UserData == "" || len(b.UserData) <= 8 && oftpString.MatchString(b.UserData)) &&
		b.CipherSuite >= 0 && b.CipherSuite <= 99 && signed && b.Authority > 0
}

func (a *oftpAcceptance) authorize(ctx context.Context, t *store.Transaction, s *Service) error {
	if t.Root != "/" || t.Actor != a.actor || t.AuthorityRevision != a.binding.Authority || s.Disk.Identity() != a.binding.StorageID {
		return store.ErrUnauthorized
	}
	if err := t.ConnectionAuthorityFence(ctx); err != nil {
		return err
	}
	if err := t.Reauthorize(ctx); err != nil {
		return err
	}
	return t.LockOFTPInbound(ctx, a.binding.Key())
}

// OFTPInboundSeen reports whether this virtual file was already accepted.
// A different announcement under the same delivery note is a conflict.
func (s *Service) OFTPInboundSeen(ctx context.Context, scope store.Scope, actor string, b store.OFTPInboundBinding) (bool, error) {
	if !validOFTPInboundBinding(b, actor) || s.Disk == nil {
		return false, ErrInput
	}
	t, err := s.DB.Begin(ctx, scope)
	if err != nil {
		return false, err
	}
	defer t.Tx.Rollback(ctx)
	if err = (&oftpAcceptance{binding: b, actor: actor}).authorize(ctx, t, s); err != nil {
		return false, err
	}
	record, err := t.OFTPInbound(ctx, b.Key())
	if errors.Is(err, store.ErrNotFound) {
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

// OFTPStaged is what arrived: the octet count, their SHA-256 and, when the
// partner asked for a signed EERP, the cipher suite's hash of them.
type OFTPStaged struct {
	Size     int64
	SHA256   string
	FileHash string
	// Compressed profile: the envelope as it travelled.
	TransmittedSize   int64
	TransmittedSHA256 string
}

// ErrOFTPEnvelope reports a compressed virtual file whose CMS envelope or
// ZLIB stream is damaged; the partner has finished sending it.
var ErrOFTPEnvelope = errors.New("the OFTP virtual file's CMS compressed envelope is damaged")

// ErrOFTPSignature reports a signed virtual file whose CMS SignedData is
// malformed or does not verify with the pinned partner certificate; the
// partner has finished sending it.
var ErrOFTPSignature = errors.New("the OFTP virtual file's signature does not verify with the pinned partner certificate")

// ErrOFTPDecryption reports an encrypted virtual file this station cannot
// decrypt (another recipient, another cipher, damaged); the partner has
// finished sending it.
var ErrOFTPDecryption = errors.New("the OFTP virtual file cannot be decrypted with this station's key")

// ErrOFTPRecords reports an enveloped F or V file whose unpacked content
// does not hold whole records of the announced format.
var ErrOFTPRecords = errors.New("the OFTP virtual file's records do not match its announced format")

// recordShape checks, as the unpacked octets pass, that an F file is whole
// records of the announced length and a V file a sequence of 2-octet
// big-endian lengths each followed by that many octets, none longer than
// the announced maximum.
type recordShape struct {
	format    byte
	max       int64
	total     int64
	need      int64 // V: octets left in the current record
	header    []byte
	violation bool
}

func (r *recordShape) Write(p []byte) (int, error) {
	r.total += int64(len(p))
	if r.format == 'F' {
		return len(p), nil
	}
	for _, c := range p {
		if r.need > 0 {
			r.need--
			continue
		}
		r.header = append(r.header, c)
		if len(r.header) == 2 {
			r.need = int64(r.header[0])<<8 | int64(r.header[1])
			if r.need > r.max {
				r.violation = true
			}
			r.header = r.header[:0]
		}
	}
	return len(p), nil
}

func (r *recordShape) complete() bool {
	if r.format == 'F' {
		return r.max > 0 && r.total%r.max == 0
	}
	return !r.violation && r.need == 0 && len(r.header) == 0
}

// recordData passes on the record data of a V file in custody's form
// (each record behind a 2-octet big-endian length), dropping the lengths.
type recordData struct {
	w      io.Writer
	need   int
	header []byte
}

func (r *recordData) Write(p []byte) (int, error) {
	for i := 0; i < len(p); {
		if r.need > 0 {
			n := min(r.need, len(p)-i)
			if _, err := r.w.Write(p[i : i+n]); err != nil {
				return i, err
			}
			r.need -= n
			i += n
			continue
		}
		r.header = append(r.header, p[i])
		i++
		if len(r.header) == 2 {
			r.need = int(r.header[0])<<8 | int(r.header[1])
			r.header = r.header[:0]
		}
	}
	return len(p), nil
}

type countingReader struct {
	r io.Reader
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

// StageOFTPFile streams a virtual file's octets into its own sealed object.
// finish runs after the last octet and before sealing (it checks the
// partner's end-of-file counts). More than bound octets is ErrCapacity. If
// an earlier attempt already sealed the object, this transmission must
// carry exactly the same octets (ErrIntegrity otherwise).
func (s *Service) StageOFTPFile(ctx context.Context, scope store.Scope, actor string, b store.OFTPInboundBinding, bound int64, data io.Reader, finish func() error) (*OFTPStaged, error) {
	return s.StageOFTPEnvelopedFile(ctx, scope, actor, b, nil, bound, data, finish)
}

// OFTPOpener unwraps a virtual file's CMS envelope as it arrives: it
// returns the inner octets, and reports io.EOF only once the envelope
// verified (signed), decrypted (encrypted) or decompressed cleanly.
type OFTPOpener func(envelope io.Reader) (io.Reader, error)

// validOFTPLayers checks a layered binding: two or three file services,
// each with the certificate pin that opened it.
func validOFTPLayers(b store.OFTPInboundBinding) bool {
	signs := b.Security == store.OFTPSecurityCMSSigned || b.Security == store.OFTPSecurityCMSSignedEncrypted
	encrypts := b.Security == store.OFTPSecurityCMSEncrypted || b.Security == store.OFTPSecurityCMSSignedEncrypted
	compresses := b.Compression == store.OFTPCompressionCMSZlib
	services := 0
	for _, on := range []bool{signs, encrypts, compresses} {
		if on {
			services++
		}
	}
	return services >= 2 && (b.Compression == "" || compresses) &&
		signs == digestPattern.MatchString(b.SignerPin) && (signs || b.SignerPin == "") &&
		encrypts == digestPattern.MatchString(b.DecryptionPin) && (encrypts || b.DecryptionPin == "")
}

// StageOFTPEnvelopedFile is StageOFTPFile for the signed and encrypted
// profiles: open unwraps the envelope with the partner's pinned
// certificate (signed) or this station's key (encrypted). Compressed files
// need no opener. The envelope is checked after the last octet and before
// the object is sealed.
func (s *Service) StageOFTPEnvelopedFile(ctx context.Context, scope store.Scope, actor string, b store.OFTPInboundBinding, open OFTPOpener, bound int64, data io.Reader, finish func() error) (*OFTPStaged, error) {
	if (b.Security != "") != (open != nil) {
		return nil, ErrInput
	}
	if !validOFTPInboundBinding(b, actor) || b.PayloadSHA256 != "" || b.FileHash != "" || b.TransmittedSize != 0 || b.TransmittedSHA256 != "" ||
		s.Disk == nil || bound < 1 || bound > s.MaxFile {
		return nil, ErrInput
	}
	name := Name(scope.Tenant, scope.Partner, store.OFTPInboundFileID(scope, b.Key()))
	copyCounted := func(w io.Writer) (*OFTPStaged, error) {
		digest := secure.NewDigest()
		var suite hash.Hash
		if b.SignedEERP {
			suite = secure.OFTPFileHash(b.CipherSuite)
		}
		staged := &OFTPStaged{}
		var n int64
		var err error
		if b.Compression == store.OFTPCompressionCMSZlib || b.Security != "" {
			// The signed EERP hashes the transmitted envelope; custody keeps
			// the unpacked original (decompressed, or the signed content
			// once its signature verified). Both are bounded by the limit.
			transmitted := secure.NewDigest()
			hashes := []io.Writer{transmitted}
			if suite != nil {
				hashes = append(hashes, suite)
			}
			wire := &countingReader{r: io.LimitReader(data, bound+1)}
			tee := io.TeeReader(wire, io.MultiWriter(hashes...))
			var original io.Reader
			if open != nil {
				original, err = open(tee)
			} else {
				original, err = secure.OpenCMSCompressed(tee)
			}
			var shape *recordShape
			if err == nil {
				// An enveloped F or V file keeps its records inside the
				// envelope (V with its 2-octet lengths, RFC 5024 §6.5).
				if b.Format == "F" || b.Format == "V" {
					shape = &recordShape{format: b.Format[0], max: b.RecordLength}
				}
				out := io.MultiWriter(w, digest)
				if shape != nil {
					out = io.MultiWriter(w, digest, shape)
				}
				n, err = io.Copy(out, io.LimitReader(original, bound+1))
			}
			if err == nil && n > bound {
				err = ErrCapacity
			}
			if err == nil && shape != nil && !shape.complete() {
				// The envelope verified; the records inside it do not fit
				// the announced format. The partner has finished sending.
				if err = finish(); err == nil {
					return nil, ErrOFTPRecords
				}
			}
			if (errors.Is(err, secure.ErrCMSSigned) || errors.Is(err, secure.ErrCMSEnveloped)) && wire.n <= bound {
				if _, drain := io.Copy(io.Discard, tee); drain == nil && wire.n <= bound && finish() == nil {
					if errors.Is(err, secure.ErrCMSEnveloped) {
						return nil, ErrOFTPDecryption
					}
					return nil, ErrOFTPSignature
				}
			}
			if errors.Is(err, secure.ErrCMSCompressed) && wire.n <= bound {
				// Let the partner finish sending, then refuse the file
				// (EFNA) instead of breaking the session.
				if _, drain := io.Copy(io.Discard, tee); drain == nil && wire.n <= bound && finish() == nil {
					return nil, ErrOFTPEnvelope
				}
			}
			if err == nil && wire.n > bound {
				err = ErrCapacity
			}
			staged.TransmittedSize, staged.TransmittedSHA256 = wire.n, hex.EncodeToString(transmitted.Sum(nil))
		} else {
			writers := []io.Writer{w, digest}
			if suite != nil && b.Format == "V" {
				// The EERP hashes the transmitted virtual file: the record
				// data alone, not the 2-octet lengths custody keeps.
				writers = append(writers, &recordData{w: suite})
			} else if suite != nil {
				writers = append(writers, suite)
			}
			n, err = io.Copy(io.MultiWriter(writers...), io.LimitReader(data, bound+1))
			if err == nil && n > bound {
				err = ErrCapacity
			}
		}
		if err != nil {
			return nil, err
		}
		if err = finish(); err != nil {
			return nil, err
		}
		if n < 1 {
			return nil, ErrInput
		}
		staged.Size, staged.SHA256 = n, hex.EncodeToString(digest.Sum(nil))
		if suite != nil {
			staged.FileHash = hex.EncodeToString(suite.Sum(nil))
		}
		return staged, nil
	}
	check, release, err := s.DB.CustodyGenerationSlot(ctx)
	if err != nil {
		return nil, err
	}
	defer release()
	if err = s.Disk.Capacity(bound, s.MaxStored); err != nil {
		return nil, err
	}
	var staged *OFTPStaged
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

// AcceptOFTP accepts the sealed virtual file: file, publication and OFTP
// record in one transaction. It reports whether the file had already been
// accepted (a concurrent session, or a retry after an unanswered EFPA).
func (s *Service) AcceptOFTP(ctx context.Context, scope store.Scope, actor string, b store.OFTPInboundBinding, size int64) (string, bool, error) {
	enveloped := b.Compression == store.OFTPCompressionCMSZlib || b.Security != ""
	if !validOFTPInboundBinding(b, actor) || !digestPattern.MatchString(b.PayloadSHA256) || s.Disk == nil || size < 1 || size > s.MaxFile ||
		b.SignedEERP == (b.FileHash == "") || enveloped != (b.TransmittedSize > 0 && digestPattern.MatchString(b.TransmittedSHA256)) {
		return "", false, ErrInput
	}
	file := store.File{ID: store.OFTPInboundFileID(scope, b.Key()), Size: size, SHA256: b.PayloadSHA256}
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
		return t.SaveOFTPInbound(ctx, &store.OFTPInbound{Binding: b, File: *f, Held: held})
	}
	_, replayed, err := s.accept(ctx, scope, key, file.Size, file.SHA256, nil,
		acceptanceOptions{target: &target, sealed: &sealedAcceptance{id: file.ID, bind: bind}, oftp: &oftpAcceptance{binding: b, actor: actor}})
	if errors.Is(err, store.ErrExists) || (err == nil && replayed) {
		seen, err := s.OFTPInboundSeen(ctx, scope, actor, b)
		if err == nil && !seen {
			// The path is taken by something that is not this file.
			err = store.ErrConflict
		}
		return file.ID, true, err
	}
	return file.ID, false, err
}

// OFTPResponsesOwed lists accepted files whose end-to-end response the
// partner has not acknowledged yet.
func (s *Service) OFTPResponsesOwed(ctx context.Context, scope store.Scope, actor, station, partner string, limit int) ([]store.OFTPInbound, error) {
	t, err := s.DB.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	if t.Root != "/" || t.Actor != actor {
		return nil, store.ErrUnauthorized
	}
	if err = t.Require("write"); err != nil {
		return nil, err
	}
	owed, err := t.OFTPResponsesOwed(ctx, station, partner, limit)
	if err != nil {
		return nil, err
	}
	return owed, t.Tx.Commit(ctx)
}

// RecordOFTPResponse records that the partner acknowledged (RTR) the
// end-to-end response for one file. Recording it twice is a conflict the
// caller can ignore: the response was delivered.
func (s *Service) RecordOFTPResponse(ctx context.Context, scope store.Scope, actor string, record *store.OFTPInbound, response *store.OFTPResponseRecord) error {
	// An EERP for a file that reached its destination, a NERP for a held
	// file whose check was rejected (PostgreSQL checks the same).
	nerp := record != nil && record.Held && record.Check == "rejected"
	if record == nil || response == nil || response.Command != map[bool]string{false: "EERP", true: "NERP"}[nerp] || !digestPattern.MatchString(response.ResponseSHA256) {
		return ErrInput
	}
	t, err := s.DB.Begin(ctx, scope)
	if err != nil {
		return err
	}
	defer t.Tx.Rollback(ctx)
	if t.Root != "/" || t.Actor != actor || t.AuthorityRevision != response.Authority {
		return store.ErrUnauthorized
	}
	if err = t.ConnectionAuthorityFence(ctx); err != nil {
		return err
	}
	if err = t.Require("write"); err != nil {
		return err
	}
	if err = t.LockOFTPInbound(ctx, record.Binding.Key()); err != nil {
		return err
	}
	stored, err := t.OFTPInbound(ctx, record.Binding.Key())
	if err != nil {
		return err
	}
	if stored.File.ID != record.File.ID {
		return store.ErrConflict
	}
	if _, err = t.OFTPResponse(ctx, record.Binding.Key()); err == nil {
		return store.ErrExists
	} else if !errors.Is(err, store.ErrNotFound) {
		return err
	}
	if err = t.SaveOFTPResponse(ctx, stored, response); err != nil {
		return err
	}
	if err = t.Reauthorize(ctx); err != nil {
		return err
	}
	return t.Tx.Commit(ctx)
}

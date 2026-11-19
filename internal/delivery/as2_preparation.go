package delivery

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/ctlplne/freightctl/internal/as2"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/store"
)

type AS2Target struct {
	Address    string `json:"address"`
	ServerName string `json:"server_name"`
	Path       string `json:"path"`
	CASHA256   string `json:"ca_sha256"`
}

type AS2PreparationRequest struct {
	Schema          int                       `json:"schema_version"`
	FileID          string                    `json:"file_id"`
	From            string                    `json:"as2_from"`
	To              string                    `json:"as2_to"`
	MediaType       string                    `json:"media_type"`
	Target          AS2Target                 `json:"target"`
	SignerPin       string                    `json:"signer_certificate_sha256"`
	RecipientPin    string                    `json:"recipient_certificate_sha256"`
	EnvelopeProfile secure.AS2EnvelopeProfile `json:"envelope_profile,omitempty"`
}

type AS2KeyFiles struct {
	SignerCertificate string `json:"signer_certificate_reference"`
	SignerKey         string `json:"signer_key_reference"`
	Recipient         string `json:"recipient_certificate_reference"`
}

type as2PreparationDefinition struct {
	Schema    int                   `json:"schema_version"`
	Request   AS2PreparationRequest `json:"request"`
	Source    store.File            `json:"source"`
	StorageID string                `json:"storage_id"`
	Authority int64                 `json:"authority_revision"`
}

type AS2PreparationResult struct {
	Preparation *store.AS2Preparation `json:"preparation"`
	Replayed    bool                  `json:"replayed"`
}

var as2SHA256 = regexp.MustCompile(`^[0-9a-f]{64}$`)

func validAS2Preparation(r AS2PreparationRequest) bool {
	if r.Schema != 1 || !store.ValidID(r.FileID) || !namePattern.MatchString(r.From) || !namePattern.MatchString(r.To) || !r.EnvelopeProfile.Valid() ||
		len(r.MediaType) > 256 || !as2SHA256.MatchString(r.SignerPin) || !as2SHA256.MatchString(r.RecipientPin) ||
		!secure.ValidHTTPSPeer(r.Target.Address, r.Target.ServerName) || !secure.ValidAS2HTTPSPath(r.Target.Path) ||
		!as2SHA256.MatchString(r.Target.CASHA256) {
		return false
	}
	mediaType, params, err := mime.ParseMediaType(r.MediaType)
	return err == nil && strings.Contains(mediaType, "/") && mime.FormatMediaType(mediaType, params) == r.MediaType
}

func (s *Service) PrepareAS2(ctx context.Context, scope store.Scope, key string, r AS2PreparationRequest, files AS2KeyFiles) (*AS2PreparationResult, error) {
	if !validAS2Preparation(r) || !keyPattern.MatchString(key) {
		return nil, ErrInput
	}
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	t, err := s.Custody.DB.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(context.Background())
	if err = require(t, true); err != nil {
		return nil, err
	}
	if err = as2SourceAuthority(ctx, t, r.FileID); err != nil {
		return nil, err
	}
	source, err := t.File(ctx, r.FileID)
	if err != nil {
		return nil, err
	}
	if s.Custody.Disk == nil {
		return nil, custody.ErrStorageIdentity
	}
	if err = s.Custody.Disk.CheckIdentity(); err != nil {
		return nil, err
	}
	definition := as2PreparationDefinition{Schema: 1, Request: r, Source: *source, StorageID: s.Custody.Disk.Identity(), Authority: t.AuthorityRevision}
	wire, meaning, err := dispatchDigest(definition)
	if err != nil {
		return nil, err
	}
	prior, err := t.AS2PreparationReplay(ctx, key, meaning)
	if err != nil {
		return nil, err
	}
	if prior != nil {
		if err = s.verifyAS2Preparation(ctx, t, prior, definition); err != nil {
			return nil, err
		}
		return &AS2PreparationResult{Preparation: prior, Replayed: true}, t.Tx.Commit(ctx)
	}

	header := []byte("Content-Type: " + r.MediaType + "\r\nContent-Transfer-Encoding: binary\r\n\r\n")
	if source.Size > s.Custody.MaxFile || source.Size > int64(secure.MaxAS2SignedEntity-len(header)) {
		return nil, store.ErrLimit
	}
	if err = t.TryCustodyGeneration(ctx); err != nil {
		return nil, err
	}
	entity, err := s.readAS2Source(ctx, scope, *source, header)
	if err != nil {
		return nil, err
	}
	defer entity.Close()
	now, err := t.DatabaseTime(ctx)
	if err != nil {
		return nil, err
	}
	envelope, proof, err := sealAS2Preparation(r, files, entity.Bytes, now)
	if err != nil {
		return nil, err
	}
	if err = recheckAS2Authority(ctx, t, source.ID); err != nil {
		return nil, err
	}
	if err = s.Custody.Disk.Capacity(int64(len(envelope)), s.Custody.MaxStored); err != nil {
		return nil, err
	}
	id := secure.NewID()
	size, hash, err := s.Custody.Disk.StageGenerated(ctx, custody.Name(scope.Tenant, scope.Partner, id), int64(len(envelope)), func(output io.Writer) error {
		_, writeErr := output.Write(envelope)
		return writeErr
	})
	if err != nil {
		return nil, err
	}
	if hash != proof.EnvelopeSHA || size != int64(len(envelope)) {
		return nil, store.ErrState
	}
	record := &store.AS2Preparation{
		ID: id, Definition: wire, DefinitionSHA256: meaning, MessageID: "<" + id + "@freightctl.invalid>",
		Date: now.Format(http.TimeFormat), SignedEntitySHA256: proof.EntitySHA, EnvelopeSHA256: hash, EnvelopeSize: size,
	}
	if err = t.Reauthorize(ctx); err != nil {
		return nil, err
	}
	if err = as2SourceAuthority(ctx, t, source.ID); err != nil {
		return nil, err
	}
	if err = t.SaveAS2Preparation(ctx, key, source.ID, definition.StorageID, record); err != nil {
		return nil, err
	}
	return &AS2PreparationResult{Preparation: record}, t.Tx.Commit(ctx)
}

func as2SourceAuthority(ctx context.Context, t *store.Transaction, id string) error {
	if err := t.FileAccessible(ctx, id); err != nil {
		return err
	}
	return t.FileAvailable(ctx, id)
}

func recheckAS2Authority(ctx context.Context, t *store.Transaction, id string) error {
	if err := t.ConnectionAuthorityFence(ctx); err != nil {
		return err
	}
	if err := t.Reauthorize(ctx); err != nil {
		return err
	}
	return as2SourceAuthority(ctx, t, id)
}

func (s *Service) readAS2Source(ctx context.Context, scope store.Scope, source store.File, header []byte) (*secure.Secret, error) {
	input, err := s.Custody.Disk.VerifiedContext(ctx, custody.Name(scope.Tenant, scope.Partner, source.ID), source.Size, source.SHA256)
	if err != nil {
		return nil, err
	}
	defer input.Close()
	entity := secure.ProtectBytes(make([]byte, len(header)+int(source.Size)))
	copy(entity.Bytes, header)
	payload := entity.Bytes[len(header):]
	if _, err = io.ReadFull(input, payload); err != nil || secure.Digest(payload) != source.SHA256 {
		entity.Close()
		return nil, store.ErrState
	}
	return entity, nil
}

func sealAS2Preparation(r AS2PreparationRequest, files AS2KeyFiles, entity []byte, now time.Time) ([]byte, as2.MessageObservation, error) {
	signer, err := secure.ReadSecret(files.SignerCertificate, secure.MaxAS2Certificate)
	if err != nil {
		return nil, as2.MessageObservation{}, err
	}
	defer signer.Close()
	recipient, err := secure.ReadSecret(files.Recipient, secure.MaxAS2Certificate)
	if err != nil {
		return nil, as2.MessageObservation{}, err
	}
	defer recipient.Close()
	key, err := secure.ReadSecret(files.SignerKey, secure.MaxAS2PrivateKey)
	if err != nil {
		return nil, as2.MessageObservation{}, err
	}
	defer key.Close()
	return as2.SealEncryptedMessage(as2.MessageRequest{Schema: 1, RecipientPin: r.RecipientPin, SignerPin: r.SignerPin, EnvelopeProfile: r.EnvelopeProfile},
		entity, recipient.Bytes, key.Bytes, signer.Bytes, now)
}

func (s *Service) verifyAS2Preparation(ctx context.Context, t *store.Transaction, value *store.AS2Preparation, definition as2PreparationDefinition) error {
	if definition.Authority != t.AuthorityRevision {
		return store.ErrUnauthorized
	}
	if s.Custody.Disk == nil || definition.StorageID != s.Custody.Disk.Identity() {
		return custody.ErrStorageIdentity
	}
	input, err := s.Custody.Disk.VerifiedContext(ctx, custody.Name(t.Scope.Tenant, t.Scope.Partner, value.ID), value.EnvelopeSize, value.EnvelopeSHA256)
	if err != nil {
		return err
	}
	if err = input.Close(); err != nil {
		return err
	}
	return recheckAS2Authority(ctx, t, definition.Source.ID)
}

// ExportAS2Preparation writes to a caller-owned private stage. A caller may
// publish that stage only after this exact definition and verified read commit.
func (s *Service) ExportAS2Preparation(ctx context.Context, scope store.Scope, id, definitionHash string, output io.Writer) (*store.AS2Preparation, error) {
	if !store.ValidID(id) || !as2SHA256.MatchString(definitionHash) || output == nil {
		return nil, ErrInput
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	t, err := s.Custody.DB.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(context.Background())
	if err = require(t, true); err != nil {
		return nil, err
	}
	record, err := t.AS2Preparation(ctx, id)
	if err != nil {
		return nil, err
	}
	if record.DefinitionSHA256 != definitionHash {
		return nil, store.ErrRevision
	}
	var definition as2PreparationDefinition
	if json.Unmarshal(record.Definition, &definition) != nil || definition.Schema != 1 || !validAS2Preparation(definition.Request) ||
		definition.Request.FileID != definition.Source.ID || record.EnvelopeSize < 1 || record.EnvelopeSize > secure.MaxAS2Envelope {
		return nil, store.ErrState
	}
	if t.AuthorityRevision != definition.Authority {
		return nil, store.ErrUnauthorized
	}
	if err = as2SourceAuthority(ctx, t, definition.Source.ID); err != nil {
		return nil, err
	}
	file, err := t.File(ctx, definition.Source.ID)
	if err != nil {
		return nil, err
	}
	if *file != definition.Source {
		return nil, store.ErrRevision
	}
	if s.Custody.Disk == nil || definition.StorageID != s.Custody.Disk.Identity() {
		return nil, custody.ErrStorageIdentity
	}
	input, err := s.Custody.Disk.VerifiedContext(ctx, custody.Name(scope.Tenant, scope.Partner, record.ID), record.EnvelopeSize, record.EnvelopeSHA256)
	if err != nil {
		return nil, err
	}
	defer input.Close()
	hash := secure.NewDigest()
	size, err := io.Copy(io.MultiWriter(output, hash), io.NewSectionReader(input, 0, record.EnvelopeSize))
	if err != nil {
		return nil, err
	}
	if size != record.EnvelopeSize || hex.EncodeToString(hash.Sum(nil)) != record.EnvelopeSHA256 {
		return nil, store.ErrState
	}
	if err = recheckAS2Authority(ctx, t, definition.Source.ID); err != nil {
		return nil, err
	}
	return record, t.Tx.Commit(ctx)
}

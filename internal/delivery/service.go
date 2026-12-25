// Package delivery implements explicit, locally approved transfer intents.
// Workflow scheduling and receiver business acknowledgments are separate work.
package delivery

import (
	"context"
	"encoding/json"
	"errors"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/ctlplne/freightctl/internal/vpath"
)

var ErrInput = errors.New("invalid delivery request")
var keyPattern = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)
var namePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

type Request struct {
	FileID         string                `json:"file_id"`
	Address        string                `json:"address"`
	User           string                `json:"user"`
	Directory      string                `json:"directory"`
	Filename       string                `json:"filename"`
	HostPublicFile string                `json:"host_public_file"`
	KeyFile        string                `json:"key_file"`
	KeyPublicFile  string                `json:"key_public_file"`
	FTPS           *FTPSDefinition       `json:"ftps,omitempty"`
	DAV            *DAVDefinition        `json:"dav,omitempty"`
	AS2            *AS2Selection         `json:"as2,omitempty"`
	JetStream      *JetStreamDefinition  `json:"jetstream,omitempty"`
	AS1            *AS1Definition        `json:"as1,omitempty"`
	AS3            *AS3Definition        `json:"as3,omitempty"`
	S3             *S3Definition         `json:"s3,omitempty"`
	AzureBlob      *AzureBlobDefinition  `json:"azure_blob,omitempty"`
	GCS            *GCSDefinition        `json:"gcs,omitempty"`
	SMB            *SMBDefinition        `json:"smb,omitempty"`
	AS4            *AS4Request           `json:"as4,omitempty"`
	OFTP2          *OFTP2Request         `json:"oftp2,omitempty"`
	PeSIT          *PeSITRequest         `json:"pesit,omitempty"`
	GraphDrive     *GraphDriveDefinition `json:"graph_drive,omitempty"`
}
type Definition struct {
	Schema         int                          `json:"schema_version"`
	Source         store.File                   `json:"source"`
	Destination    secure.SSHDestination        `json:"destination"`
	Directory      string                       `json:"directory"`
	Filename       string                       `json:"filename"`
	StorageID      string                       `json:"storage_id"`
	Root           string                       `json:"namespace_root"`
	Authority      int64                        `json:"authority_revision"`
	Binding        *store.ExecutionBinding      `json:"workflow_binding,omitempty"`
	Encryption     *store.EncryptionPolicy      `json:"encryption,omitempty"`
	DispatchPolicy *store.ApprovalPolicyBinding `json:"dispatch_approval_policy,omitempty"`
	Transfer       *store.DeliveryCiphertext    `json:"-"`
	FTPS           *FTPSDefinition              `json:"ftps,omitempty"`
	DAV            *DAVDefinition               `json:"dav,omitempty"`
	AS2            *AS2Definition               `json:"as2,omitempty"`
	JetStream      *JetStreamDefinition         `json:"jetstream,omitempty"`
	AS1            *AS1Definition               `json:"as1,omitempty"`
	AS3            *AS3Definition               `json:"as3,omitempty"`
	S3             *S3Definition                `json:"s3,omitempty"`
	AzureBlob      *AzureBlobDefinition         `json:"azure_blob,omitempty"`
	GCS            *GCSDefinition               `json:"gcs,omitempty"`
	SMB            *SMBDefinition               `json:"smb,omitempty"`
	AS4            *AS4Definition               `json:"as4,omitempty"`
	OFTP2          *OFTP2Definition             `json:"oftp2,omitempty"`
	PeSIT          *PeSITDefinition             `json:"pesit,omitempty"`
	GraphDrive     *GraphDriveDefinition        `json:"graph_drive,omitempty"`
}
type Result struct {
	Delivery *store.Delivery `json:"delivery"`
	Replayed bool            `json:"replayed"`
}
type Service struct {
	Custody *custody.Service
	// Limit, if set, says how long one attempt may last instead of
	// AttemptLimit.
	Limit func(size int64) time.Duration
}

func require(t *store.Transaction, management bool) error {
	if t.Root != "/" {
		return store.ErrForbidden
	}
	for _, p := range []string{"read", "deliver"} {
		if err := t.Require(p); err != nil {
			return err
		}
	}
	if management {
		for _, p := range []string{"admin", "connections_manage"} {
			if err := t.Require(p); err != nil {
				return err
			}
		}
	}
	return nil
}
func (s *Service) Create(ctx context.Context, scope store.Scope, key string, r Request) (*Result, error) {
	if r.AS2 != nil {
		return s.createAS2Delivery(ctx, scope, key, r)
	}
	if !keyPattern.MatchString(key) || !store.ValidID(r.FileID) || !namePattern.MatchString(r.Filename) {
		return nil, ErrInput
	}
	// A JetStream message has a subject, an AS1 message a mailbox, an AS3
	// message its own partner folder, an S3 object, Azure blob or Cloud
	// Storage object a name, an SMB file its own folder on the share, an
	// AS4 message an endpoint and an OFTP2 virtual file a partner station,
	// not a directory.
	directory := ""
	if r.JetStream == nil && r.AS1 == nil && r.AS3 == nil && r.S3 == nil && r.AzureBlob == nil && r.GCS == nil && r.SMB == nil && r.AS4 == nil && r.OFTP2 == nil && r.PeSIT == nil && r.GraphDrive == nil {
		canonical, err := vpath.Canonical(r.Directory)
		if err != nil || canonical != r.Directory || vpath.ControlPath(canonical) {
			return nil, ErrInput
		}
		directory = canonical
	} else if r.Directory != "" {
		return nil, ErrInput
	}
	destination, ftps, err := requestDestination(r)
	if err != nil {
		return nil, err
	}
	t, err := s.Custody.DB.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	if err = require(t, true); err != nil {
		return nil, err
	}
	if err = t.FileAccessible(ctx, r.FileID); err != nil {
		return nil, err
	}
	file, err := t.File(ctx, r.FileID)
	if err != nil {
		return nil, err
	}
	if file.Size > s.Custody.MaxFile || (r.JetStream != nil && file.Size > maxJetStreamFile) || (r.AS1 != nil && file.Size > maxAS1File) || (r.AS3 != nil && file.Size > maxAS3File) {
		return nil, store.ErrLimit
	}
	if s.Custody.Disk == nil {
		return nil, custody.ErrStorageIdentity
	}
	if err = s.Custody.Disk.CheckIdentity(); err != nil {
		return nil, err
	}
	definition := Definition{Schema: 1, Source: *file, Destination: destination, Directory: directory, Filename: r.Filename, StorageID: s.Custody.Disk.Identity(), Root: t.Root, Authority: t.AuthorityRevision}
	if ftps != nil {
		definition.Schema, definition.FTPS = 2, ftps
	}
	if r.DAV != nil {
		copy := *r.DAV
		definition.Schema, definition.DAV = 3, &copy
	}
	if r.JetStream != nil {
		copy := *r.JetStream
		definition.Schema, definition.JetStream = 5, &copy
	}
	if r.AS1 != nil {
		copy := *r.AS1
		// The signed entity is fixed now, so the receipt's MIC can be
		// checked against the definition by Go and by PostgreSQL.
		if copy.SignedEntitySHA256, err = s.as1EntityDigest(ctx, scope, *file, r.Filename); err != nil {
			return nil, err
		}
		definition.Schema, definition.AS1 = 6, &copy
	}
	if r.AS3 != nil {
		copy := *r.AS3
		if copy.SignedEntitySHA256, err = s.as1EntityDigest(ctx, scope, *file, r.Filename); err != nil {
			return nil, err
		}
		definition.Schema, definition.AS3 = 7, &copy
	}
	if r.S3 != nil {
		copy := *r.S3
		definition.Schema, definition.S3 = 8, &copy
	}
	if r.AzureBlob != nil {
		copy := *r.AzureBlob
		definition.Schema, definition.AzureBlob = 9, &copy
	}
	if r.GCS != nil {
		copy := *r.GCS
		definition.Schema, definition.GCS = 10, &copy
	}
	if r.SMB != nil {
		copy := *r.SMB
		definition.Schema, definition.SMB = 11, &copy
	}
	if r.AS4 != nil {
		// The message identity is minted in saveDraft, after the replay check.
		definition.Schema, definition.AS4 = 12, &AS4Definition{Destination: r.AS4.Destination, Pull: r.AS4.Pull, Keys: r.AS4.Keys,
			Message: r.AS4.message(*file, "", "", ""), ReceiverContract: r.AS4.ReceiverContract}
	}
	if r.GraphDrive != nil {
		copy := *r.GraphDrive
		definition.Schema, definition.GraphDrive = 15, &copy
	}
	if r.PeSIT != nil {
		// The transfer's number and stamp are minted in saveDraft, after
		// the replay check.
		definition.Schema, definition.PeSIT = 14, &PeSITDefinition{PeSITRequest: *r.PeSIT}
	}
	if r.OFTP2 != nil {
		// The virtual file's date and time are minted in saveDraft, after
		// the replay check.
		definition.Schema, definition.OFTP2 = 13, &OFTP2Definition{OFTP2Request: *r.OFTP2}
	}
	return s.saveDraft(ctx, t, key, definition)
}

func (s *Service) saveDraft(ctx context.Context, t *store.Transaction, key string, definition Definition) (*Result, error) {
	encoded, err := json.Marshal(definition)
	if err != nil {
		return nil, err
	}
	hash := secure.Digest(encoded)
	prior, err := t.DeliveryReplay(ctx, key, hash)
	if err != nil {
		return nil, err
	}
	if prior != nil {
		return &Result{prior, true}, t.Tx.Commit(ctx)
	}
	meaning := hash
	if definition.AS4 != nil {
		minted, err := t.DatabaseTime(ctx)
		if err != nil {
			return nil, err
		}
		mintAS4Identity(&definition, minted)
		if !definition.AS4.Valid(definition.Source) {
			return nil, ErrInput
		}
	}
	if definition.PeSIT != nil {
		minted, err := t.DatabaseTime(ctx)
		if err != nil {
			return nil, err
		}
		mintPeSITIdentity(&definition, minted)
		if !definition.PeSIT.Valid(definition.Source) {
			return nil, ErrInput
		}
	}
	if definition.OFTP2 != nil {
		minted, err := t.DatabaseTime(ctx)
		if err != nil {
			return nil, err
		}
		mintOFTP2Identity(&definition, minted)
		if !definition.OFTP2.Valid(definition.Source) {
			return nil, ErrInput
		}
	}
	if err = BindDispatchPolicy(ctx, t, &definition); err != nil {
		return nil, err
	}
	encoded, hash, err = dispatchDigest(definition)
	if err != nil {
		return nil, err
	}
	if err = t.DeliveryAdmission(ctx, 1); err != nil {
		return nil, err
	}
	now, err := t.DatabaseTime(ctx)
	if err != nil {
		return nil, err
	}
	d := &store.Delivery{ID: secure.NewID(), FileID: definition.Source.ID, Definition: encoded, DefinitionHash: hash, State: "draft", Revision: 1, NextAt: now, Observation: json.RawMessage(`{}`)}
	if err = t.SaveDelivery(ctx, d, 0); err != nil {
		if definition.AS2 != nil && as2DeliveryDuplicate(err) {
			return nil, store.ErrConflict
		}
		return nil, err
	}
	if err = t.DeliveryReceipt(ctx, key, meaning, d); err != nil {
		return nil, err
	}
	if err = t.Reauthorize(ctx); err != nil {
		return nil, err
	}
	return &Result{d, false}, t.Tx.Commit(ctx)
}
func storedDefinition(d *store.Delivery) (*Definition, error) {
	var spec Definition
	if json.Unmarshal(d.Definition, &spec) != nil || !validProtocolDefinition(&spec) || spec.Source.ID != d.FileID {
		return nil, store.ErrState
	}
	// JSONB reorders keys; the hash identifies the original typed definition.
	encoded, err := json.Marshal(spec)
	if err != nil || secure.Digest(encoded) != d.DefinitionHash {
		return nil, store.ErrState
	}
	return &spec, nil
}

func (s *Service) begin(ctx context.Context, scope store.Scope, id string, lock bool) (*store.Transaction, *store.Delivery, *Definition, error) {
	t, err := s.Custody.DB.Begin(ctx, scope)
	if err != nil {
		return nil, nil, nil, err
	}
	d, spec, err := scopedDelivery(ctx, t, id, lock)
	if err != nil {
		t.Tx.Rollback(ctx)
		return nil, nil, nil, err
	}
	return t, d, spec, nil
}

func scopedDelivery(ctx context.Context, t *store.Transaction, id string, lock bool) (*store.Delivery, *Definition, error) {
	if err := require(t, false); err != nil {
		return nil, nil, err
	}
	d, err := t.Delivery(ctx, id, lock)
	if err != nil {
		return nil, nil, err
	}
	spec, err := storedDefinition(d)
	if err != nil {
		return nil, nil, err
	}
	if spec.Root != t.Root || spec.Authority != t.AuthorityRevision {
		return nil, nil, store.ErrUnauthorized
	}
	if err = t.FileAccessible(ctx, d.FileID); err != nil {
		return nil, nil, err
	}
	file, err := t.File(ctx, d.FileID)
	if err != nil {
		return nil, nil, err
	}
	if *file != spec.Source {
		return nil, nil, store.ErrState
	}
	return d, spec, nil
}

func requestDestination(r Request) (secure.SSHDestination, *FTPSDefinition, error) {
	if r.GraphDrive != nil {
		if r.FTPS != nil || r.DAV != nil || r.AS2 != nil || r.JetStream != nil || r.AS1 != nil || r.AS3 != nil || r.S3 != nil || r.AzureBlob != nil || r.GCS != nil || r.SMB != nil || r.AS4 != nil || r.OFTP2 != nil || r.PeSIT != nil || r.Address != "" || r.User != "" || r.Directory != "" || r.HostPublicFile != "" || r.KeyFile != "" || r.KeyPublicFile != "" || !ValidFTPSFilename(r.Filename) || !r.GraphDrive.Valid() {
			return secure.SSHDestination{}, nil, ErrInput
		}
		return secure.SSHDestination{}, nil, nil
	}
	if r.PeSIT != nil {
		if r.FTPS != nil || r.DAV != nil || r.AS2 != nil || r.JetStream != nil || r.AS1 != nil || r.AS3 != nil || r.S3 != nil || r.AzureBlob != nil || r.GCS != nil || r.SMB != nil || r.AS4 != nil || r.OFTP2 != nil || r.Address != "" || r.User != "" || r.Directory != "" || r.HostPublicFile != "" || r.KeyFile != "" || r.KeyPublicFile != "" || !ValidFTPSFilename(r.Filename) || !r.PeSIT.Valid() {
			return secure.SSHDestination{}, nil, ErrInput
		}
		return secure.SSHDestination{}, nil, nil
	}
	if r.OFTP2 != nil {
		if r.FTPS != nil || r.DAV != nil || r.AS2 != nil || r.JetStream != nil || r.AS1 != nil || r.AS3 != nil || r.S3 != nil || r.AzureBlob != nil || r.GCS != nil || r.SMB != nil || r.AS4 != nil || r.PeSIT != nil || r.Address != "" || r.User != "" || r.Directory != "" || r.HostPublicFile != "" || r.KeyFile != "" || r.KeyPublicFile != "" || !ValidFTPSFilename(r.Filename) || !r.OFTP2.Valid() {
			return secure.SSHDestination{}, nil, ErrInput
		}
		return secure.SSHDestination{}, nil, nil
	}
	if r.AS4 != nil {
		if r.FTPS != nil || r.DAV != nil || r.AS2 != nil || r.JetStream != nil || r.AS1 != nil || r.AS3 != nil || r.S3 != nil || r.AzureBlob != nil || r.GCS != nil || r.SMB != nil || r.Address != "" || r.User != "" || r.Directory != "" || r.HostPublicFile != "" || r.KeyFile != "" || r.KeyPublicFile != "" || !ValidFTPSFilename(r.Filename) || !r.AS4.Valid() {
			return secure.SSHDestination{}, nil, ErrInput
		}
		return secure.SSHDestination{}, nil, nil
	}
	if r.SMB != nil {
		if r.FTPS != nil || r.DAV != nil || r.AS2 != nil || r.JetStream != nil || r.AS1 != nil || r.AS3 != nil || r.S3 != nil || r.AzureBlob != nil || r.GCS != nil || r.Address != "" || r.User != "" || r.Directory != "" || r.HostPublicFile != "" || r.KeyFile != "" || r.KeyPublicFile != "" || !ValidFTPSFilename(r.Filename) || !secure.ValidSMBName(r.Filename) || !r.SMB.Valid() {
			return secure.SSHDestination{}, nil, ErrInput
		}
		return secure.SSHDestination{}, nil, nil
	}
	if r.GCS != nil {
		if r.FTPS != nil || r.DAV != nil || r.AS2 != nil || r.JetStream != nil || r.AS1 != nil || r.AS3 != nil || r.S3 != nil || r.AzureBlob != nil || r.SMB != nil || r.Address != "" || r.User != "" || r.Directory != "" || r.HostPublicFile != "" || r.KeyFile != "" || r.KeyPublicFile != "" || !ValidFTPSFilename(r.Filename) || !r.GCS.Valid() {
			return secure.SSHDestination{}, nil, ErrInput
		}
		return secure.SSHDestination{}, nil, nil
	}
	if r.AzureBlob != nil {
		if r.FTPS != nil || r.DAV != nil || r.AS2 != nil || r.JetStream != nil || r.AS1 != nil || r.AS3 != nil || r.S3 != nil || r.Address != "" || r.User != "" || r.Directory != "" || r.HostPublicFile != "" || r.KeyFile != "" || r.KeyPublicFile != "" || !ValidFTPSFilename(r.Filename) || !r.AzureBlob.Valid() {
			return secure.SSHDestination{}, nil, ErrInput
		}
		return secure.SSHDestination{}, nil, nil
	}
	if r.S3 != nil {
		if r.FTPS != nil || r.DAV != nil || r.AS2 != nil || r.JetStream != nil || r.AS1 != nil || r.AS3 != nil || r.Address != "" || r.User != "" || r.Directory != "" || r.HostPublicFile != "" || r.KeyFile != "" || r.KeyPublicFile != "" || !ValidFTPSFilename(r.Filename) || !r.S3.Valid() {
			return secure.SSHDestination{}, nil, ErrInput
		}
		return secure.SSHDestination{}, nil, nil
	}
	if r.AS3 != nil {
		if r.FTPS != nil || r.DAV != nil || r.AS2 != nil || r.JetStream != nil || r.AS1 != nil || r.Address != "" || r.User != "" || r.Directory != "" || r.HostPublicFile != "" || r.KeyFile != "" || r.KeyPublicFile != "" || !ValidFTPSFilename(r.Filename) || !r.AS3.ValidRequest() {
			return secure.SSHDestination{}, nil, ErrInput
		}
		return secure.SSHDestination{}, nil, nil
	}
	if r.AS1 != nil {
		if r.FTPS != nil || r.DAV != nil || r.AS2 != nil || r.JetStream != nil || r.Address != "" || r.User != "" || r.Directory != "" || r.HostPublicFile != "" || r.KeyFile != "" || r.KeyPublicFile != "" || !ValidFTPSFilename(r.Filename) || !r.AS1.ValidRequest() {
			return secure.SSHDestination{}, nil, ErrInput
		}
		return secure.SSHDestination{}, nil, nil
	}
	if r.JetStream != nil {
		if r.FTPS != nil || r.DAV != nil || r.AS2 != nil || r.Address != "" || r.User != "" || r.Directory != "" || r.HostPublicFile != "" || r.KeyFile != "" || r.KeyPublicFile != "" || !ValidFTPSFilename(r.Filename) || !r.JetStream.Valid() {
			return secure.SSHDestination{}, nil, ErrInput
		}
		return secure.SSHDestination{}, nil, nil
	}
	if r.DAV != nil {
		if r.FTPS != nil || r.Address != "" || r.User != "" || r.HostPublicFile != "" || r.KeyFile != "" || r.KeyPublicFile != "" || !ValidFTPSFilename(r.Filename) || !r.DAV.Valid(r.Directory) {
			return secure.SSHDestination{}, nil, ErrInput
		}
		return secure.SSHDestination{}, nil, nil
	}
	if r.FTPS != nil {
		if r.Address != "" || r.User != "" || r.HostPublicFile != "" || r.KeyFile != "" || r.KeyPublicFile != "" || !ValidFTPSFilename(r.Filename) || !validFTPSDefinition(r.FTPS, r.Directory) {
			return secure.SSHDestination{}, nil, ErrInput
		}
		copy := *r.FTPS
		return secure.SSHDestination{}, &copy, nil
	}
	keyFile, err := filepath.Abs(r.KeyFile)
	if err != nil {
		return secure.SSHDestination{}, nil, ErrInput
	}
	host, err := secure.ReadSSHPublic(r.HostPublicFile)
	if err != nil {
		return secure.SSHDestination{}, nil, err
	}
	public, err := secure.ReadSSHPublic(r.KeyPublicFile)
	if err != nil {
		return secure.SSHDestination{}, nil, err
	}
	d := secure.SSHDestination{Address: r.Address, User: r.User, Host: host, KeyFile: keyFile, KeyFingerprint: public.Fingerprint}
	return d, nil, secure.ValidateSSHDestination(d)
}
func (s *Service) Status(ctx context.Context, scope store.Scope, id string) (*store.Delivery, error) {
	t, d, _, err := s.begin(ctx, scope, id, false)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	return d, t.Tx.Commit(ctx)
}
func (s *Service) Command(ctx context.Context, scope store.Scope, id, key, action, hash string, revision int64) (*Result, error) {
	if !keyPattern.MatchString(key) || (action != "approve" && action != "cancel" && action != "retry" && action != "release") {
		return nil, ErrInput
	}
	// Lock receipt before the intent in every command to keep lock ordering stable.
	t, err := s.Custody.DB.Begin(ctx, scope)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	if err = require(t, true); err != nil {
		return nil, err
	}
	meaning := secure.Digest([]byte(action + ":" + id + ":" + hash + ":" + strconv.FormatInt(revision, 10)))
	prior, err := t.DeliveryReplay(ctx, key, meaning)
	if err != nil {
		return nil, err
	}
	if prior != nil { // Recheck frozen authority even when returning the original receipt.
		var spec Definition
		if json.Unmarshal(prior.Definition, &spec) != nil || spec.Authority != t.AuthorityRevision || spec.Root != t.Root {
			return nil, store.ErrUnauthorized
		}
		if err = t.FileAccessible(ctx, prior.FileID); err != nil {
			return nil, err
		}
		return &Result{prior, true}, t.Tx.Commit(ctx)
	}
	d, err := t.Delivery(ctx, id, true)
	if err != nil {
		return nil, err
	}
	var spec Definition
	if json.Unmarshal(d.Definition, &spec) != nil || spec.Authority != t.AuthorityRevision || spec.Root != t.Root {
		return nil, store.ErrUnauthorized
	}
	if err = t.FileAccessible(ctx, d.FileID); err != nil {
		return nil, err
	}
	if d.DefinitionHash != hash {
		return nil, store.ErrRevision
	}
	if d.Revision != revision {
		// While an attempt stages, its worker renews the lease now and then,
		// and each renewal is a revision. A cancel aimed at that same attempt
		// is still current; any other change makes it stale.
		renewed := false
		if action == "cancel" && d.State == "staging" {
			if renewed, err = t.DeliveryStagedSince(ctx, d.ID, revision, d.Revision, d.Fence); err != nil {
				return nil, err
			}
		}
		if !renewed {
			return nil, store.ErrRevision
		}
	}
	switch action {
	case "approve":
		if d.State != "draft" {
			return nil, store.ErrState
		}
		d.State = "queued"
	case "retry":
		// An ambiguous AS2 delivery is sent once more if its contract with
		// the receiver says so; anything else has nothing to repeat.
		again := func() error { return TryAgain(ctx, t, d) }
		if d.State == "ambiguous" {
			again = func() error { return queueAS2Replay(ctx, t, d, &spec) }
		}
		if err = again(); err != nil {
			return nil, err
		}
	case "release":
		// A delivery held after a restore goes back to the queue only when
		// its owner says so, having asked the receiver whether the copy
		// the lost records cannot show did arrive.
		if !heldAfterRestore(d) {
			return nil, store.ErrState
		}
		now, err := t.DatabaseTime(ctx)
		if err != nil {
			return nil, err
		}
		d.State, d.Observation, d.LeaseOwner, d.LeaseUntil, d.NextAt = "queued", json.RawMessage(`{"code":"released_after_restore"}`), "", nil, now
	case "cancel":
		switch d.State {
		case "draft", "queued", "retry", "ambiguous":
			d.State = "cancelled"
		case "staging":
			if err = CancelWhileStaging(ctx, t, d, "cancelled_while_staging"); err != nil {
				return nil, err
			}
		case "blocked":
			// Only a hold after a restore can be cancelled this way; other
			// blocks keep their own recovery paths.
			if !heldAfterRestore(d) {
				return nil, store.ErrState
			}
			d.State, d.Observation = "cancelled", json.RawMessage(`{"code":"cancelled_after_restore"}`)
		default:
			return nil, store.ErrState
		}
	}
	previous := d.Revision
	d.Revision++
	if err = t.SaveDelivery(ctx, d, previous); err != nil {
		return nil, err
	}
	if err = t.DeliveryReceipt(ctx, key, meaning, d); err != nil {
		return nil, err
	}
	if err = t.Reauthorize(ctx); err != nil {
		return nil, err
	}
	return &Result{d, false}, t.Tx.Commit(ctx)
}

func (s *Service) storage(spec *Definition) error {
	if s.Custody.Disk == nil || s.Custody.Disk.Identity() != spec.StorageID {
		return custody.ErrStorageIdentity
	}
	return s.Custody.Disk.CheckIdentity()
}
func clearLease(d *store.Delivery) { d.LeaseOwner = ""; d.LeaseUntil = nil }

// CancelWhileStaging cancels a staging delivery in memory; the caller
// journals it. Staging means a worker may be writing to a stage name, or
// uploading parts, that the receiver does not treat as delivered: every
// protocol records its publication intent before the step that delivers.
// So the cancellation is honest. It clears the lease, so the worker's next
// lease check or renewal is refused and it stops before that intent; the
// fence and attempt count stay. An AS2 contracted replay is refused, as by
// migration 176's guard: its receiver contract decides how an unconfirmed
// send ends. code names who cancelled. Call it before raising the revision.
func CancelWhileStaging(ctx context.Context, t *store.Transaction, d *store.Delivery, code string) error {
	var spec Definition
	if d.State != "staging" || json.Unmarshal(d.Definition, &spec) != nil {
		return store.ErrState
	}
	replay, err := as2ReplayAuthorized(ctx, t, d, &spec)
	if err != nil {
		return err
	}
	if replay {
		return store.ErrState
	}
	d.State = "cancelled"
	clearLease(d)
	d.Observation = observation(code)
	return nil
}
func observation(code string) json.RawMessage {
	b, _ := json.Marshal(map[string]string{"code": code})
	return b
}

// presentedHostKey is a host key as type and SHA-256 fingerprint, the way
// ssh-keygen -l names it: "ssh-ed25519 SHA256:" and 43 base64 characters.
var presentedHostKey = regexp.MustCompile(`^[a-z0-9@.-]{1,64} SHA256:[A-Za-z0-9+/]{43}$`)

// hostKeyChangedObservation names the key the receiver showed instead of
// the pinned one, so the operator can compare it with the partner's word
// before pinning anything. A key that could not be read is left out. stages
// are the temporary files that may still be with the partner.
func hostKeyChangedObservation(presented string, stages []begunStage) json.RawMessage {
	o := map[string]any{"code": "receiver_host_key_changed"}
	if presentedHostKey.MatchString(presented) {
		o["presented_host_key"] = presented
	}
	if len(stages) > 0 {
		o["stages"] = stages
	}
	b, _ := json.Marshal(o)
	return b
}
func (s *Service) Claim(ctx context.Context, scope store.Scope, id, owner string) (*store.Delivery, *Definition, error) {
	if !store.ValidID(owner) {
		return nil, nil, ErrInput
	}
	t, d, spec, err := s.begin(ctx, scope, id, true)
	if err != nil {
		return nil, nil, err
	}
	defer t.Tx.Rollback(ctx)
	if spec.Encryption != nil {
		if _, err = t.EncryptionKey(ctx, *spec.Encryption); err != nil {
			return nil, nil, err
		}
	}
	if err = t.CheckExecutionBinding(ctx, spec.Binding); err != nil {
		return nil, nil, err
	}
	if err = t.CheckOutboundDispatch(ctx, id); err != nil {
		return nil, nil, err
	}
	if err = s.storage(spec); err != nil {
		return nil, nil, err
	}
	now, err := t.DatabaseTime(ctx)
	if err != nil {
		return nil, nil, err
	}
	if d.State == "publishing" && d.LeaseUntil != nil && !d.LeaseUntil.After(now) {
		prior := d.Revision
		d.Revision++
		d.State = "ambiguous"
		clearLease(d)
		d.Observation = observation("worker_lost_during_publication")
		if err = t.SaveDelivery(ctx, d, prior); err != nil {
			return nil, nil, err
		}
		return d, spec, t.Tx.Commit(ctx)
	}
	if d.State != "queued" && d.State != "retry" && !(d.State == "staging" && d.LeaseUntil != nil && !d.LeaseUntil.After(now)) {
		return nil, nil, store.ErrState
	}
	if d.NextAt.After(now) {
		return nil, nil, store.ErrState
	}
	previous := d.Revision
	replay, err := as2ReplayAuthorized(ctx, t, d, spec)
	if err != nil {
		return nil, nil, err
	}
	spent, err := consentSpent(ctx, t, d)
	if err != nil {
		return nil, nil, err
	}
	spent = spent || d.Attempts >= MaxAttempts
	earlier, err := earlierStages(ctx, t, d, spec)
	if err != nil {
		return nil, nil, err
	}
	d.Revision++
	if replay && (!as2ReplayInWindow(spec.AS2.ReceiverContract, now) || spent) {
		d.State = "ambiguous"
		clearLease(d)
		d.Observation = observation(as2ReplayAbandoned)
	} else if spent {
		d.State = "blocked"
		clearLease(d)
		d.Observation = observation(exhausted)
	} else {
		until := now.Add(shortLease)
		d.State = "staging"
		d.Fence++
		d.Attempts++
		d.LeaseOwner = owner
		d.LeaseUntil = &until
		d.Observation = observationWith("claimed", earlier)
	}
	if err = t.SaveDelivery(ctx, d, previous); err != nil {
		return nil, nil, err
	}
	return d, spec, t.Tx.Commit(ctx)
}
func (s *Service) transition(ctx context.Context, scope store.Scope, id, owner string, fence int64, next string, obs json.RawMessage) (*store.Delivery, error) {
	t, d, spec, err := s.begin(ctx, scope, id, true)
	if err != nil {
		return nil, err
	}
	defer t.Tx.Rollback(ctx)
	previous := d.Revision
	if err = s.prepareTransition(ctx, t, d, spec, owner, fence, next, obs); err != nil {
		return nil, err
	}
	if err = t.SaveDelivery(ctx, d, previous); err != nil {
		return nil, err
	}
	return d, t.Tx.Commit(ctx)
}

// prepareTransition validates the current lease and authority and mutates only
// the supplied in-memory delivery. The caller journals it in this transaction.
func (s *Service) prepareTransition(ctx context.Context, t *store.Transaction, d *store.Delivery, spec *Definition, owner string, fence int64, next string, obs json.RawMessage) error {
	var err error
	if spec.Encryption != nil && next != "blocked" && next != "retry" {
		if _, err = t.EncryptionKey(ctx, *spec.Encryption); err != nil {
			return err
		}
	}
	if next == "blocked" || next == "retry" || next == "ambiguous" {
		err = t.CheckExecutionObservationBinding(ctx, spec.Binding)
	} else {
		err = t.CheckExecutionBinding(ctx, spec.Binding)
	}
	if err != nil {
		return err
	}
	if next != "blocked" && next != "retry" && next != "ambiguous" {
		if err = t.CheckOutboundDispatch(ctx, d.ID); err != nil {
			return err
		}
	}
	if spec.AS2 != nil && (next == "publishing" || next == "succeeded") {
		if err = recheckAS2Authority(ctx, t, d.FileID); err != nil {
			return err
		}
	}
	if err = s.storage(spec); err != nil {
		return err
	}
	now, err := t.DatabaseTime(ctx)
	if err != nil {
		return err
	}
	if d.LeaseOwner != owner || d.Fence != fence || d.LeaseUntil == nil || !d.LeaseUntil.After(now) {
		return store.ErrRevision
	}
	if next == "publishing" || next == "retry" || next == "blocked" {
		replay, err := as2ReplayAuthorized(ctx, t, d, spec)
		if err != nil {
			return err
		}
		if replay && (next != "publishing" || !as2ReplayInWindow(spec.AS2.ReceiverContract, now)) {
			if d.State != "staging" {
				return store.ErrState
			}
			d.Revision++
			d.State = "ambiguous"
			clearLease(d)
			d.Observation = observation(as2ReplayAbandoned)
			return nil
		}
	}
	d.Revision++
	switch next {
	case "renew", "renew-long":
		until := now.Add(shortLease)
		if next == "renew-long" {
			until = now.Add(longLease)
		}
		d.LeaseUntil = &until
	case "publishing":
		if d.State != "staging" {
			return store.ErrState
		}
		d.State = next
	case "succeeded", "ambiguous":
		if d.State != "publishing" {
			return store.ErrState
		}
		d.State = next
		clearLease(d)
	case "retry", "blocked":
		if d.State != "staging" {
			return store.ErrState
		}
		d.State = next
		clearLease(d)
		d.NextAt = now.Add(retryPause(d.Attempts))
	default:
		return store.ErrState
	}
	if obs != nil {
		d.Observation = obs
	}
	return nil
}
func (s *Service) checkLease(ctx context.Context, scope store.Scope, id, owner string, fence int64) error {
	t, d, spec, err := s.begin(ctx, scope, id, false)
	if err != nil {
		return err
	}
	defer t.Tx.Rollback(ctx)
	if spec.Encryption != nil {
		if _, err = t.EncryptionKey(ctx, *spec.Encryption); err != nil {
			return err
		}
	}
	if err = t.CheckExecutionBinding(ctx, spec.Binding); err != nil {
		return err
	}
	if err = t.CheckOutboundDispatch(ctx, id); err != nil {
		return err
	}
	if spec.AS2 != nil {
		if err = t.FileAvailable(ctx, d.FileID); err != nil {
			return err
		}
	}
	now, err := t.DatabaseTime(ctx)
	if err != nil {
		return err
	}
	if d.LeaseOwner != owner || d.Fence != fence || d.LeaseUntil == nil || !d.LeaseUntil.After(now) || (d.State != "staging" && d.State != "publishing") {
		return store.ErrRevision
	}
	if d.State == "publishing" {
		replay, err := as2ReplayAuthorized(ctx, t, d, spec)
		if err != nil {
			return err
		}
		if replay && !as2ReplayInWindow(spec.AS2.ReceiverContract, now) {
			return store.ErrState
		}
	}
	if err = s.storage(spec); err != nil {
		return err
	}
	return t.Tx.Commit(ctx)
}
func finalPath(d *store.Delivery, spec *Definition) string {
	return path.Join(spec.Directory, d.ID+"-"+spec.Filename)
}

// heldAfterRestore says a delivery is blocked because restore-hold stopped
// it after a restore from backup.
func heldAfterRestore(d *store.Delivery) bool {
	var o struct {
		Code string `json:"code"`
	}
	return d.State == "blocked" && json.Unmarshal(d.Observation, &o) == nil && o.Code == "held_after_restore"
}

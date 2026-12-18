package delivery

import (
	"context"
	"encoding/json"
	"errors"
	"os"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
)

// SMBDefinition is the distinct schema11 profile: one accepted file becomes
// one file named <delivery id>-<filename> in one folder of one SMB share.
// The folder is the part of the share the receiver's operator granted;
// freightctl never names a path outside it.
type SMBDefinition struct {
	Destination      secure.SMBDestination     `json:"destination"`
	Folder           string                    `json:"folder"`
	ReceiverContract store.SMBReceiverContract `json:"receiver_contract"`
}

func (s *SMBDefinition) Valid() bool {
	if s == nil {
		return false
	}
	c := s.ReceiverContract
	return secure.ValidateSMBDestination(s.Destination) == nil && secure.ValidSMBFolder(s.Folder) &&
		c.Schema == 1 && dispatchHashPattern.MatchString(c.DocumentSHA256) && c.Visibility == "hidden-partial-then-rename" &&
		c.Overwrite == "rename-no-replace" && c.Duplicates == "file-names-delivery-id" && c.Receipt == "full-readback"
}

// smbFinalPath is the share-relative final path with "/" separators.
func smbFinalPath(d *store.Delivery, spec *Definition) string {
	name := d.ID + "-" + spec.Filename
	if spec.SMB.Folder == "" {
		return name
	}
	return spec.SMB.Folder + "/" + name
}

func smbEffect(d *store.Delivery, spec *Definition) *store.OutboundDispatchEffect {
	s := spec.SMB
	dest := s.Destination
	return &store.OutboundDispatchEffect{Protocol: "smb", Address: dest.Address, User: dest.User, Filename: spec.Filename, FinalPath: smbFinalPath(d, spec),
		SMB: &store.OutboundSMBEffect{Profile: "freightctl-smb3-encrypted-v1", ServerName: dest.ServerName, Share: dest.Share, Domain: dest.Domain,
			PasswordReferenceHash: secure.Digest([]byte(dest.PasswordFile)), Folder: s.Folder, ReceiverContract: s.ReceiverContract}}
}

func smbReceipt(d *store.Delivery, spec *Definition, reconciled bool) json.RawMessage {
	value := map[string]any{"code": "smb_file_integrity_observed", "protocol": "smb", "server_name": spec.SMB.Destination.ServerName, "share": spec.SMB.Destination.Share,
		"path": smbFinalPath(d, spec), "size_bytes": spec.Source.Size, "sha256": spec.Source.SHA256, "dialect": "3.1.1", "encrypted": true,
		"rename_acknowledged": !reconciled, "readback_matched": true, "reconciled": reconciled, "business_acceptance": "unknown"}
	result, _ := json.Marshal(value)
	return result
}

func historicalSMBOutcome(raw json.RawMessage) (bool, error) {
	var h struct {
		Reconciled *bool `json:"reconciled"`
	}
	if json.Unmarshal(raw, &h) != nil || h.Reconciled == nil {
		return false, store.ErrState
	}
	return *h.Reconciled, nil
}

func smbClient(ctx context.Context, d *store.Delivery, spec *Definition, check func() error) (*secure.SMBDeliveryClient, error) {
	return secure.NewSMBDeliveryClient(ctx, spec.SMB.Destination, spec.SMB.Folder, spec.Filename, d.ID, spec.Source.Size, spec.Source.SHA256, check)
}

// workSMB writes and reads back the hidden partial file while the delivery
// is still staging: nothing is visible under the final name, so a broken
// attempt is retried and the next one rewrites the partial file. The
// publish intent is committed before the rename, the one call that makes
// bytes visible; after it every failure is ambiguous and only a read-only
// reconciliation can resolve it.
func (s *Service) workSMB(ctx context.Context, scope store.Scope, d *store.Delivery, spec *Definition, owner string, fence int64, check func() error, source *os.File) (*store.Delivery, error) {
	id := d.ID
	client, err := smbClient(ctx, d, spec, check)
	refused := func(err error, otherwise string) (*store.Delivery, error) {
		switch {
		case errors.Is(err, secure.ErrSMBTrust):
			return s.transition(ctx, scope, id, owner, fence, "blocked", observation("smb_trust_reference_changed"))
		case errors.Is(err, secure.ErrSMBEncryption):
			return s.transition(ctx, scope, id, owner, fence, "blocked", observation("smb_encryption_refused"))
		case errors.Is(err, secure.ErrSMBCredential):
			return s.transition(ctx, scope, id, owner, fence, "blocked", observation("smb_credentials_refused"))
		case errors.Is(err, secure.ErrSMBDenied):
			return s.transition(ctx, scope, id, owner, fence, "blocked", observation("smb_access_denied"))
		case errors.Is(err, secure.ErrSMBNotFound):
			return s.transition(ctx, scope, id, owner, fence, "blocked", observation("smb_share_or_folder_missing"))
		case errors.Is(err, secure.ErrSMBBusy):
			return s.transition(ctx, scope, id, owner, fence, "retry", observation("smb_receiver_busy"))
		}
		return s.transition(ctx, scope, id, owner, fence, "retry", observation(otherwise))
	}
	if err != nil {
		return refused(err, "smb_receiver_unavailable")
	}
	defer client.Close()
	// The final name belongs to exactly this delivery. A file there that
	// reads back as exactly its bytes, with this delivery's partial name gone
	// (so its rename happened), was published by an earlier attempt whose
	// record was lost (a database restored from a backup taken before the
	// rename): record it rather than upload a second copy. Anything else was
	// written by someone else; never replace it.
	if err = client.RequireAbsent(ctx); errors.Is(err, secure.ErrSMBOccupied) {
		if client.RequireRenamed(ctx) == nil {
			if _, verr := client.VerifyFinal(ctx); verr == nil {
				return s.reconcileReserved(ctx, scope, id, owner, fence, check, func(d *store.Delivery) json.RawMessage {
					return smbReceipt(d, spec, true)
				})
			}
		}
		return s.transition(ctx, scope, id, owner, fence, "blocked", observation("smb_file_occupied"))
	} else if err != nil {
		return refused(err, "smb_receiver_unavailable")
	}
	if err = client.Upload(ctx, source); err != nil {
		return refused(err, "smb_upload_incomplete")
	}
	d, err = s.transition(ctx, scope, id, owner, fence, "publishing", observation("smb_rename_intent_committed"))
	if err != nil {
		return nil, err
	}
	ambiguous := func(code string) (*store.Delivery, error) {
		return s.transition(ctx, scope, id, owner, fence, "ambiguous", observation(code))
	}
	if err = check(); err != nil {
		return ambiguous("smb_rename_authority_unconfirmed")
	}
	if err = client.Publish(ctx); errors.Is(err, secure.ErrSMBOccupied) {
		return ambiguous("smb_rename_refused_file_exists")
	} else if err != nil {
		return ambiguous("smb_rename_outcome_uncertain")
	}
	if _, err = client.VerifyFinal(ctx); err != nil {
		return ambiguous("smb_readback_uncertain")
	}
	return s.transition(ctx, scope, id, owner, fence, "succeeded", smbReceipt(d, spec, false))
}

// observeSMB only stats the partial name and reads the final name. No
// write, removal or rename is reachable from here. The partial file must be
// gone: while it exists, this delivery never renamed it, so even the exact
// bytes at the final name are someone else's.
func observeSMB(ctx context.Context, d *store.Delivery, spec *Definition, check func() error) error {
	client, err := smbClient(ctx, d, spec, check)
	if err != nil {
		return err
	}
	defer client.Close()
	if err = client.RequireRenamed(ctx); err != nil {
		return err
	}
	_, err = client.VerifyFinal(ctx)
	return err
}

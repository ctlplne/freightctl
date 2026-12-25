package delivery

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
	"github.com/ctlplne/freightctl/internal/vpath"
)

// DAVDefinition is a distinct schema3 direct-delivery profile. Read-only DAV
// collection connections cannot be selected here. Registered workflow/encryption
// support requires its own exact bindings and is refused by this first profile.
type DAVDefinition struct {
	Destination      secure.HTTPSReadDestination `json:"destination"`
	StagingDirectory string                      `json:"staging_directory"`
	ReceiverContract store.DAVReceiverContract   `json:"receiver_contract"`
}

func (d *DAVDefinition) Valid(directory string) bool {
	if d == nil || secure.ValidateHTTPSReadDestination(d.Destination) != nil {
		return false
	}
	for _, p := range []string{directory, d.StagingDirectory} {
		canonical, err := vpath.Canonical(p)
		if err != nil || canonical != p || len(p) > 768 || vpath.ControlPath(p) {
			return false
		}
	}
	if vpath.Within(directory, d.StagingDirectory) || vpath.Within(d.StagingDirectory, directory) {
		return false
	}
	c := d.ReceiverContract
	return c.Schema == 1 && dispatchHashPattern.MatchString(c.DocumentSHA256) && c.StagingVisibility == "receiver-private" && c.Put == "exclusive-create" && c.Move == "source-etag-no-overwrite" && c.Duplicates == "receiver-deduplicates-delivery-id" && c.Receipt == "exact-readback"
}

func davStagingPath(d *store.Delivery, spec *Definition) string {
	return path.Join(spec.DAV.StagingDirectory, ".freightctl-"+d.ID+".partial")
}

func davEffect(d *store.Delivery, spec *Definition) *store.OutboundDispatchEffect {
	dest := spec.DAV.Destination
	proof := &store.OutboundDAVEffect{Profile: "freightctl-webdav-delivery-v1", Authentication: "bearer", ServerName: dest.ServerName, CASHA256: dest.CASHA256, CAReferenceHash: secure.Digest([]byte(dest.CAFile)), StagingPath: davStagingPath(d, spec), ReceiverContract: spec.DAV.ReceiverContract}
	if dest.Authentication == "basic" {
		proof.Authentication, proof.PasswordReferenceHash = "basic", secure.Digest([]byte(dest.PasswordFile))
	} else {
		proof.TokenReferenceHash = secure.Digest([]byte(dest.TokenFile))
	}
	return &store.OutboundDispatchEffect{Protocol: "webdav", Address: dest.Address, User: dest.User, Directory: spec.Directory, Filename: spec.Filename, FinalPath: finalPath(d, spec), DAV: proof}
}

// davReceipt records what the receiver showed; certificateNotAfter, when
// known, is when the receiver's presented certificate expires.
func davReceipt(d *store.Delivery, spec *Definition, reconciled bool, certificateNotAfter time.Time) json.RawMessage {
	value := map[string]any{"code": "remote_file_integrity_observed", "protocol": "webdav", "path": finalPath(d, spec), "size_bytes": spec.Source.Size, "sha256": spec.Source.SHA256, "ca_sha256": spec.DAV.Destination.CASHA256, "receiver_contract_sha256": spec.DAV.ReceiverContract.DocumentSHA256, "upload_completion_acknowledged": !reconciled, "readback_completion_acknowledged": true, "move_acknowledged": !reconciled, "source_etag_conditioned": !reconciled, "overwrite": "F", "file_fsync_acknowledged": false, "reconciled": reconciled, "business_acceptance": "unknown", "directory_power_loss_durability": "not established"}
	if !certificateNotAfter.IsZero() {
		value["receiver_certificate_not_after"] = certificateNotAfter.UTC().Format(time.RFC3339)
	}
	result, _ := json.Marshal(value)
	return result
}

// workDAV uses the exact immutable descriptor, the sending place, the renewing
// lease, the fence and the live dispatch checks of Work.
//
// The partner's agreement (DAVReceiverContract) says that its staging folder is
// private. So a PUT into it that breaks off can be repeated: the next attempt
// takes the file if it is whole, and otherwise replaces it. The file is read
// back from there before the publishing intent is committed. From MOVE on nobody
// can be sure any more, and nothing is sent again.
//
// stages says whether an earlier attempt has begun the file, and is kept up to
// date for whoever ends this one.
func (s *Service) workDAV(ctx context.Context, scope store.Scope, d *store.Delivery, spec *Definition, owner string, fence int64, check func() error, source *os.File, stages *[]begunStage) (*store.Delivery, error) {
	retry := func(code string) (*store.Delivery, error) {
		return s.transition(ctx, scope, d.ID, owner, fence, "retry", observationWith(code, *stages))
	}
	client, err := secure.NewDAVDeliveryClient(ctx, spec.DAV.Destination, davStagingPath(d, spec), finalPath(d, spec), spec.Source.Size, spec.Source.SHA256, check)
	if err != nil {
		return retry("dav_receiver_identity_unavailable")
	}
	defer client.Close()
	client.Attempt(fence)
	// The final path names exactly this delivery. If it already holds
	// exactly the approved bytes, an earlier attempt published them and this
	// record lost that fact (a database restored from a backup taken before
	// the publication): record what the receiver shows instead of staging a
	// second copy. Anything else there is never replaced, and blocks. The
	// first request carries the TLS handshake, so say when the partner's
	// certificate was refused.
	present, err := client.FinalPresent(ctx)
	if err != nil {
		if secure.PeerRefusal(err) {
			return retry(receiverRefusal(err))
		}
		return retry("dav_final_absence_unconfirmed")
	}
	if present {
		if client.VerifyFinal(ctx) == nil {
			return s.reconcileReserved(ctx, scope, d.ID, owner, fence, check, func(r *store.Delivery) json.RawMessage {
				return davReceipt(r, spec, true, client.PeerCertificateNotAfter())
			})
		}
		return s.transition(ctx, scope, d.ID, owner, fence, "blocked", observation("reserved_destination_exists_or_unreadable"))
	}
	whole := false
	if err = client.RequireVacantStage(ctx); errors.Is(err, secure.ErrDAVStageOccupied) && len(*stages) > 0 {
		whole, err = client.ResumeStage(ctx)
	}
	if err != nil {
		if errors.Is(err, secure.ErrDAVStageOccupied) {
			return s.transition(ctx, scope, d.ID, owner, fence, "blocked", observation("dav_stage_occupied"))
		}
		// The first request carries the TLS handshake: say when the
		// partner's certificate was refused, not that the stage is unknown.
		if secure.PeerRefusal(err) {
			return retry(receiverRefusal(err))
		}
		return retry("dav_stage_absence_unconfirmed")
	}
	*stages = []begunStage{{Fence: fence}}
	if !whole {
		if err = client.PutStage(ctx, source); err != nil {
			return retry("receiver_stage_write_failed")
		}
		if err = client.VerifyStage(ctx); errors.Is(err, secure.ErrDAVOtherBytes) {
			return retry("receiver_stage_integrity_failed")
		} else if err != nil {
			return retry("receiver_stage_read_failed")
		}
	}
	d, err = s.transition(ctx, scope, d.ID, owner, fence, "publishing", observation("dav_move_intent_committed"))
	if err != nil {
		return nil, err
	}
	ambiguous := func(code string) (*store.Delivery, error) {
		return s.transition(ctx, scope, d.ID, owner, fence, "ambiguous", observation(code))
	}
	if err = client.Publish(ctx); err != nil {
		return ambiguous("dav_move_outcome_uncertain")
	}
	if err = client.VerifyFinal(ctx); err != nil {
		return ambiguous("dav_final_integrity_uncertain")
	}
	return s.transition(ctx, scope, d.ID, owner, fence, "succeeded", davReceipt(d, spec, false, client.PeerCertificateNotAfter()))
}

func observeDAV(ctx context.Context, d *store.Delivery, spec *Definition, check func() error) error {
	client, err := secure.NewDAVDeliveryClient(ctx, spec.DAV.Destination, davStagingPath(d, spec), finalPath(d, spec), spec.Source.Size, spec.Source.SHA256, check)
	if err != nil {
		return err
	}
	defer client.Close()
	// Only the exact final GET is performed. No stage write,MOVE or cleanup is
	// reachable through this function,including after missing/mismatched bytes.
	return client.VerifyFinal(ctx)
}

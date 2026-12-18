package delivery

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
)

// AzureBlobDefinition is the distinct schema9 profile: one accepted file
// becomes one block blob at Prefix/<delivery id>-<filename> in one container
// of an Azure Blob Storage account. The prefix is the part of the container
// the receiver's operator granted; freightctl never names a blob outside it.
type AzureBlobDefinition struct {
	Destination      secure.AzureBlobDestination     `json:"destination"`
	Prefix           string                          `json:"prefix"`
	ReceiverContract store.AzureBlobReceiverContract `json:"receiver_contract"`
}

func (a *AzureBlobDefinition) Valid() bool {
	if a == nil {
		return false
	}
	c := a.ReceiverContract
	return secure.ValidateAzureBlobDestination(a.Destination) == nil && len(a.Prefix) <= 512 && secure.ValidAzureBlobName(a.Prefix) &&
		c.Schema == 1 && dispatchHashPattern.MatchString(c.DocumentSHA256) && c.Visibility == "put-block-list" &&
		c.Overwrite == "if-none-match" && c.Duplicates == "blob-names-delivery-id" && c.Receipt == "metadata-and-full-readback"
}

func azureBlobName(d *store.Delivery, spec *Definition) string {
	return spec.AzureBlob.Prefix + "/" + d.ID + "-" + spec.Filename
}

// azureBlocks is the number of blocks the file always splits into.
func azureBlocks(size int64) int64 {
	return (size + secure.AzureBlockSize - 1) / secure.AzureBlockSize
}

func azureBlobEffect(d *store.Delivery, spec *Definition) *store.OutboundDispatchEffect {
	a := spec.AzureBlob
	dest := a.Destination
	return &store.OutboundDispatchEffect{Protocol: "azure-blob", Address: dest.Address, User: dest.Account, Filename: spec.Filename, FinalPath: azureBlobName(d, spec),
		AzureBlob: &store.OutboundAzureBlobEffect{Profile: "freightctl-azure-blob-block-v1", ServerName: dest.ServerName, CASHA256: dest.CASHA256, CAReferenceHash: secure.Digest([]byte(dest.CAFile)),
			SASReferenceHash: secure.Digest([]byte(dest.SASFile)), Account: dest.Account, Container: dest.Container, Prefix: a.Prefix, ReceiverContract: a.ReceiverContract}}
}

// azureBlobOutcome is what an attempt observed. A reconciliation only reads,
// so it never claims the commit answer.
type azureBlobOutcome struct {
	ETag      string
	VersionID string
	Committed bool
	// NotAfter is when the endpoint certificate the upload saw expires;
	// zero for a receipt reconciled by reading the blob back.
	NotAfter time.Time
}

func azureBlobReceipt(d *store.Delivery, spec *Definition, o azureBlobOutcome, reconciled bool) json.RawMessage {
	value := map[string]any{"code": "azure_blob_integrity_observed", "protocol": "azure-blob", "account": spec.AzureBlob.Destination.Account, "container": spec.AzureBlob.Destination.Container,
		"blob": azureBlobName(d, spec), "etag": o.ETag, "version_id": o.VersionID, "size_bytes": spec.Source.Size, "sha256": spec.Source.SHA256, "blocks": azureBlocks(spec.Source.Size),
		"commit_acknowledged": o.Committed && !reconciled, "readback_matched": true, "reconciled": reconciled, "business_acceptance": "unknown"}
	if notAfter := receiverNotAfterText(o.NotAfter); notAfter != "" {
		value["receiver_certificate_not_after"] = notAfter
	}
	result, _ := json.Marshal(value)
	return result
}

func historicalAzureBlobOutcome(raw json.RawMessage) (azureBlobOutcome, bool, error) {
	var h struct {
		ETag      *string `json:"etag"`
		VersionID *string `json:"version_id"`
		Committed *bool   `json:"commit_acknowledged"`
		Reconcile *bool   `json:"reconciled"`
		NotAfter  *string `json:"receiver_certificate_not_after"`
	}
	if json.Unmarshal(raw, &h) != nil || h.ETag == nil || h.VersionID == nil || h.Committed == nil || h.Reconcile == nil {
		return azureBlobOutcome{}, false, store.ErrState
	}
	notAfter, ok := historicalReceiverNotAfter(h.NotAfter)
	if !ok {
		return azureBlobOutcome{}, false, store.ErrState
	}
	return azureBlobOutcome{ETag: *h.ETag, VersionID: *h.VersionID, Committed: *h.Committed, NotAfter: notAfter}, *h.Reconcile, nil
}

func azureBlobClient(ctx context.Context, d *store.Delivery, spec *Definition, check func() error) (*secure.AzureBlobDeliveryClient, error) {
	return secure.NewAzureBlobDeliveryClient(ctx, spec.AzureBlob.Destination, azureBlobName(d, spec), d.ID, spec.Source.Size, spec.Source.SHA256, check)
}

// workAzureBlob stages blocks while the delivery is still staging: staged
// blocks are invisible, so a broken attempt is retried and the next one
// stages every block again under new IDs. The publish intent is committed
// before Put Block List, the one call that makes bytes visible; after it
// every failure is ambiguous and only a read-only reconciliation can
// resolve it.
func (s *Service) workAzureBlob(ctx context.Context, scope store.Scope, d *store.Delivery, spec *Definition, owner string, fence int64, check func() error, source *os.File) (*store.Delivery, error) {
	id := d.ID
	client, err := azureBlobClient(ctx, d, spec, check)
	switch {
	case errors.Is(err, secure.ErrAzureTrust):
		return s.transition(ctx, scope, id, owner, fence, "blocked", observation("azure_trust_reference_changed"))
	case err != nil:
		return s.transition(ctx, scope, id, owner, fence, "retry", observation("azure_receiver_unavailable"))
	}
	defer client.Close()
	refused := func(err error, otherwise string) (*store.Delivery, error) {
		switch {
		case errors.Is(err, secure.ErrAzureDenied):
			return s.transition(ctx, scope, id, owner, fence, "blocked", observation("azure_access_denied"))
		case errors.Is(err, secure.ErrAzureCredential):
			return s.transition(ctx, scope, id, owner, fence, "blocked", observation("azure_credentials_refused"))
		case errors.Is(err, secure.ErrAzureContainer):
			return s.transition(ctx, scope, id, owner, fence, "blocked", observation("azure_container_missing"))
		case errors.Is(err, secure.ErrAzureBusy):
			return s.transition(ctx, scope, id, owner, fence, "retry", observation("azure_receiver_busy"))
		}
		return s.transition(ctx, scope, id, owner, fence, "retry", observation(otherwise))
	}
	// The name belongs to exactly this delivery. A blob there that carries
	// this delivery's own metadata and exactly its bytes was committed by an
	// earlier attempt whose record was lost (a database restored from a
	// backup taken before the commit): record it rather than upload a second
	// copy. Anything else was committed by someone else; never replace it.
	if err = client.RequireAbsent(ctx); errors.Is(err, secure.ErrAzureOccupied) {
		if object, verr := client.VerifyFinal(ctx); verr == nil {
			return s.reconcileReserved(ctx, scope, id, owner, fence, check, func(d *store.Delivery) json.RawMessage {
				return azureBlobReceipt(d, spec, azureBlobOutcome{ETag: object.ETag, VersionID: object.VersionID}, true)
			})
		}
		return s.transition(ctx, scope, id, owner, fence, "blocked", observation("azure_blob_occupied"))
	} else if err != nil {
		return refused(err, "azure_receiver_unavailable")
	}
	staging, err := client.StageBlocks(ctx, source)
	if err != nil {
		return refused(err, "azure_blocks_incomplete")
	}
	d, err = s.transition(ctx, scope, id, owner, fence, "publishing", observation("azure_commit_intent_committed"))
	if err != nil {
		return nil, err
	}
	ambiguous := func(code string) (*store.Delivery, error) {
		return s.transition(ctx, scope, id, owner, fence, "ambiguous", observation(code))
	}
	if err = check(); err != nil {
		return ambiguous("azure_commit_authority_unconfirmed")
	}
	etag, err := client.Commit(ctx, staging)
	if errors.Is(err, secure.ErrAzureOccupied) {
		return ambiguous("azure_commit_refused_blob_exists")
	} else if err != nil {
		return ambiguous("azure_commit_outcome_uncertain")
	}
	object, err := client.VerifyFinal(ctx)
	if err != nil || object.ETag != etag {
		return ambiguous("azure_readback_uncertain")
	}
	return s.transition(ctx, scope, id, owner, fence, "succeeded", azureBlobReceipt(d, spec, azureBlobOutcome{ETag: object.ETag, VersionID: object.VersionID, Committed: true, NotAfter: client.PeerCertificateNotAfter()}, false))
}

// observeAzureBlob performs only HEAD and GET of the exact blob. No staging
// or commit is reachable from here.
func observeAzureBlob(ctx context.Context, d *store.Delivery, spec *Definition, check func() error) (*secure.AzureObject, error) {
	client, err := azureBlobClient(ctx, d, spec, check)
	if err != nil {
		return nil, err
	}
	defer client.Close()
	return client.VerifyFinal(ctx)
}

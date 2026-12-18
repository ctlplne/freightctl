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

// GCSDefinition is the distinct schema10 profile: one accepted file becomes
// one object at Prefix/<delivery id>-<filename> in one Cloud Storage bucket.
// The prefix is the part of the bucket the receiver's operator granted;
// freightctl never names an object outside it.
type GCSDefinition struct {
	Destination      secure.GCSDestination     `json:"destination"`
	Prefix           string                    `json:"prefix"`
	ReceiverContract store.GCSReceiverContract `json:"receiver_contract"`
}

func (g *GCSDefinition) Valid() bool {
	if g == nil {
		return false
	}
	c := g.ReceiverContract
	return secure.ValidateGCSDestination(g.Destination) == nil && len(g.Prefix) <= 512 && secure.ValidGCSObjectName(g.Prefix) &&
		c.Schema == 1 && dispatchHashPattern.MatchString(c.DocumentSHA256) && c.Visibility == "resumable-finalize" &&
		c.Overwrite == "if-generation-match-0" && c.Duplicates == "object-names-delivery-id" && c.Receipt == "generation-and-full-readback"
}

func gcsObjectName(d *store.Delivery, spec *Definition) string {
	return spec.GCS.Prefix + "/" + d.ID + "-" + spec.Filename
}

// gcsChunks is the number of upload requests: every full chunk but the
// last, then the finalizing one (one request for an empty file).
func gcsChunks(size int64) int64 {
	return max(1, (size+secure.GCSChunkSize-1)/secure.GCSChunkSize)
}

func gcsEffect(d *store.Delivery, spec *Definition) *store.OutboundDispatchEffect {
	g := spec.GCS
	dest := g.Destination
	return &store.OutboundDispatchEffect{Protocol: "gcs", Address: dest.Address, User: dest.ServiceAccount, Filename: spec.Filename, FinalPath: gcsObjectName(d, spec),
		GCS: &store.OutboundGCSEffect{Profile: "freightctl-gcs-resumable-v1", ServerName: dest.ServerName, CASHA256: dest.CASHA256, CAReferenceHash: secure.Digest([]byte(dest.CAFile)),
			KeyReferenceHash: secure.Digest([]byte(dest.KeyFile)), ServiceAccount: dest.ServiceAccount, Bucket: dest.Bucket, Prefix: g.Prefix, ReceiverContract: g.ReceiverContract}}
}

// gcsOutcome is what an attempt observed. A reconciliation only reads, so it
// never claims the finalization answer.
type gcsOutcome struct {
	Generation string
	Finalized  bool
	// NotAfter is when the endpoint certificate the upload saw expires;
	// zero for a receipt reconciled by reading the object back.
	NotAfter time.Time
}

func gcsReceipt(d *store.Delivery, spec *Definition, o gcsOutcome, reconciled bool) json.RawMessage {
	value := map[string]any{"code": "gcs_object_integrity_observed", "protocol": "gcs", "bucket": spec.GCS.Destination.Bucket, "object": gcsObjectName(d, spec),
		"generation": o.Generation, "size_bytes": spec.Source.Size, "sha256": spec.Source.SHA256, "chunks": gcsChunks(spec.Source.Size),
		"finalize_acknowledged": o.Finalized && !reconciled, "readback_matched": true, "reconciled": reconciled, "business_acceptance": "unknown"}
	if notAfter := receiverNotAfterText(o.NotAfter); notAfter != "" {
		value["receiver_certificate_not_after"] = notAfter
	}
	result, _ := json.Marshal(value)
	return result
}

func historicalGCSOutcome(raw json.RawMessage) (gcsOutcome, bool, error) {
	var h struct {
		Generation *string `json:"generation"`
		Finalized  *bool   `json:"finalize_acknowledged"`
		Reconcile  *bool   `json:"reconciled"`
		NotAfter   *string `json:"receiver_certificate_not_after"`
	}
	if json.Unmarshal(raw, &h) != nil || h.Generation == nil || h.Finalized == nil || h.Reconcile == nil {
		return gcsOutcome{}, false, store.ErrState
	}
	notAfter, ok := historicalReceiverNotAfter(h.NotAfter)
	if !ok {
		return gcsOutcome{}, false, store.ErrState
	}
	return gcsOutcome{Generation: *h.Generation, Finalized: *h.Finalized, NotAfter: notAfter}, *h.Reconcile, nil
}

func gcsClient(ctx context.Context, d *store.Delivery, spec *Definition, source *os.File, check func() error) (*secure.GCSDeliveryClient, error) {
	return secure.NewGCSDeliveryClient(ctx, spec.GCS.Destination, gcsObjectName(d, spec), d.ID, spec.Source.Size, spec.Source.SHA256, source, check)
}

// workGCS uploads every chunk but the last while the delivery is still
// staging: an unfinalized upload is invisible, so a broken attempt is
// retried and the next one opens a new upload. The publish intent is
// committed before the finalizing request, the one call that makes bytes
// visible; after it every failure is ambiguous and only a read-only
// reconciliation can resolve it.
func (s *Service) workGCS(ctx context.Context, scope store.Scope, d *store.Delivery, spec *Definition, owner string, fence int64, check func() error, source *os.File) (*store.Delivery, error) {
	id := d.ID
	client, err := gcsClient(ctx, d, spec, source, check)
	switch {
	case errors.Is(err, secure.ErrGCSTrust):
		return s.transition(ctx, scope, id, owner, fence, "blocked", observation("gcs_trust_reference_changed"))
	case err != nil:
		return s.transition(ctx, scope, id, owner, fence, "retry", observation("gcs_receiver_unavailable"))
	}
	defer client.Close()
	refused := func(err error, otherwise string) (*store.Delivery, error) {
		switch {
		case errors.Is(err, secure.ErrGCSDenied):
			return s.transition(ctx, scope, id, owner, fence, "blocked", observation("gcs_access_denied"))
		case errors.Is(err, secure.ErrGCSCredential):
			return s.transition(ctx, scope, id, owner, fence, "blocked", observation("gcs_credentials_refused"))
		case errors.Is(err, secure.ErrGCSNotFound):
			return s.transition(ctx, scope, id, owner, fence, "blocked", observation("gcs_bucket_missing"))
		case errors.Is(err, secure.ErrGCSBusy):
			return s.transition(ctx, scope, id, owner, fence, "retry", observation("gcs_receiver_busy"))
		}
		return s.transition(ctx, scope, id, owner, fence, "retry", observation(otherwise))
	}
	// The name belongs to exactly this delivery. An object there that carries
	// this delivery's own metadata and exactly its bytes was finalized by an
	// earlier attempt whose record was lost (a database restored from a
	// backup taken before the finalize): record it rather than upload a
	// second copy. Anything else was written by someone else; never replace it.
	if err = client.RequireAbsent(ctx); errors.Is(err, secure.ErrGCSOccupied) {
		if read, verr := client.VerifyFinal(ctx, ""); verr == nil {
			return s.reconcileReserved(ctx, scope, id, owner, fence, check, func(d *store.Delivery) json.RawMessage {
				return gcsReceipt(d, spec, gcsOutcome{Generation: read.Generation}, true)
			})
		}
		return s.transition(ctx, scope, id, owner, fence, "blocked", observation("gcs_object_occupied"))
	} else if err != nil {
		return refused(err, "gcs_receiver_unavailable")
	}
	upload, err := client.Upload(ctx, source)
	if err != nil {
		return refused(err, "gcs_upload_incomplete")
	}
	d, err = s.transition(ctx, scope, id, owner, fence, "publishing", observation("gcs_finalize_intent_committed"))
	if err != nil {
		return nil, err
	}
	ambiguous := func(code string) (*store.Delivery, error) {
		return s.transition(ctx, scope, id, owner, fence, "ambiguous", observation(code))
	}
	if err = check(); err != nil {
		return ambiguous("gcs_finalize_authority_unconfirmed")
	}
	object, err := client.Finalize(ctx, upload, source)
	if errors.Is(err, secure.ErrGCSOccupied) {
		return ambiguous("gcs_finalize_refused_object_exists")
	} else if err != nil {
		return ambiguous("gcs_finalize_outcome_uncertain")
	}
	read, err := client.VerifyFinal(ctx, object.Generation)
	if err != nil {
		return ambiguous("gcs_readback_uncertain")
	}
	return s.transition(ctx, scope, id, owner, fence, "succeeded", gcsReceipt(d, spec, gcsOutcome{Generation: read.Generation, Finalized: true, NotAfter: client.PeerCertificateNotAfter()}, false))
}

// observeGCS performs only GETs of the exact object. No upload or
// finalization is reachable from here.
func observeGCS(ctx context.Context, d *store.Delivery, spec *Definition, check func() error) (*secure.GCSObject, error) {
	client, err := gcsClient(ctx, d, spec, nil, check)
	if err != nil {
		return nil, err
	}
	defer client.Close()
	return client.VerifyFinal(ctx, "")
}

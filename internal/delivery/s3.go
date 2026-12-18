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

// S3Definition is the distinct schema8 profile: one accepted file becomes
// one object at Prefix/<delivery id>-<filename> in one bucket of an
// S3-compatible service. The prefix is the part of the bucket the receiver's
// operator granted this access key; freightctl never names a key outside it.
type S3Definition struct {
	Destination      secure.S3Destination     `json:"destination"`
	Prefix           string                   `json:"prefix"`
	ReceiverContract store.S3ReceiverContract `json:"receiver_contract"`
}

func (s *S3Definition) Valid() bool {
	if s == nil {
		return false
	}
	c := s.ReceiverContract
	return secure.ValidateS3Destination(s.Destination) == nil && len(s.Prefix) <= 512 && secure.ValidS3Key(s.Prefix) &&
		c.Schema == 1 && dispatchHashPattern.MatchString(c.DocumentSHA256) && c.Visibility == "complete-multipart-upload" &&
		c.Overwrite == "if-none-match" && c.Duplicates == "key-names-delivery-id" && c.Receipt == "metadata-and-full-readback"
}

func s3Key(d *store.Delivery, spec *Definition) string {
	return spec.S3.Prefix + "/" + d.ID + "-" + spec.Filename
}

// s3Parts is the number of parts the file always splits into.
func s3Parts(size int64) int64 {
	if size == 0 {
		return 1
	}
	return (size + secure.S3PartSize - 1) / secure.S3PartSize
}

func s3Effect(d *store.Delivery, spec *Definition) *store.OutboundDispatchEffect {
	s := spec.S3
	dest := s.Destination
	return &store.OutboundDispatchEffect{Protocol: "s3", Address: dest.Address, User: dest.AccessKeyID, Filename: spec.Filename, FinalPath: s3Key(d, spec),
		S3: &store.OutboundS3Effect{Profile: "freightctl-s3-multipart-v1", ServerName: dest.ServerName, CASHA256: dest.CASHA256, CAReferenceHash: secure.Digest([]byte(dest.CAFile)),
			SecretReferenceHash: secure.Digest([]byte(dest.SecretFile)), Region: dest.Region, Bucket: dest.Bucket, Prefix: s.Prefix, ReceiverContract: s.ReceiverContract}}
}

// s3Outcome is what an attempt observed. A reconciliation only reads, so
// it never claims the completion answer or reused parts.
type s3Outcome struct {
	ETag      string
	VersionID string
	Reused    int64
	Completed bool
	// NotAfter is when the endpoint certificate the upload saw expires;
	// zero for a receipt reconciled by reading the object back.
	NotAfter time.Time
}

func s3Receipt(d *store.Delivery, spec *Definition, o s3Outcome, reconciled bool) json.RawMessage {
	value := map[string]any{"code": "s3_object_integrity_observed", "protocol": "s3", "bucket": spec.S3.Destination.Bucket, "key": s3Key(d, spec), "etag": o.ETag, "version_id": o.VersionID,
		"size_bytes": spec.Source.Size, "sha256": spec.Source.SHA256, "parts": s3Parts(spec.Source.Size), "parts_reused": o.Reused, "complete_acknowledged": o.Completed && !reconciled,
		"readback_matched": true, "reconciled": reconciled, "business_acceptance": "unknown"}
	if notAfter := receiverNotAfterText(o.NotAfter); notAfter != "" {
		value["receiver_certificate_not_after"] = notAfter
	}
	result, _ := json.Marshal(value)
	return result
}

func historicalS3Outcome(raw json.RawMessage) (s3Outcome, bool, error) {
	var h struct {
		ETag      *string `json:"etag"`
		VersionID *string `json:"version_id"`
		Reused    *int64  `json:"parts_reused"`
		Completed *bool   `json:"complete_acknowledged"`
		Reconcile *bool   `json:"reconciled"`
		NotAfter  *string `json:"receiver_certificate_not_after"`
	}
	if json.Unmarshal(raw, &h) != nil || h.ETag == nil || h.VersionID == nil || h.Reused == nil || h.Completed == nil || h.Reconcile == nil {
		return s3Outcome{}, false, store.ErrState
	}
	notAfter, ok := historicalReceiverNotAfter(h.NotAfter)
	if !ok {
		return s3Outcome{}, false, store.ErrState
	}
	return s3Outcome{ETag: *h.ETag, VersionID: *h.VersionID, Reused: *h.Reused, Completed: *h.Completed, NotAfter: notAfter}, *h.Reconcile, nil
}

func s3Client(ctx context.Context, d *store.Delivery, spec *Definition, check func() error) (*secure.S3DeliveryClient, error) {
	return secure.NewS3DeliveryClient(ctx, spec.S3.Destination, s3Key(d, spec), d.ID, spec.Source.Size, spec.Source.SHA256, check)
}

// workS3 uploads parts while the delivery is still staging: parts are
// invisible until completion, so a broken upload is retried, and the next
// attempt reuses every part whose SHA-256 the service already holds. The
// publish intent is committed before CompleteMultipartUpload, the one call
// that makes bytes visible; after it every failure is ambiguous and only a
// read-only reconciliation can resolve it.
func (s *Service) workS3(ctx context.Context, scope store.Scope, d *store.Delivery, spec *Definition, owner string, fence int64, check func() error, source *os.File) (*store.Delivery, error) {
	id := d.ID
	client, err := s3Client(ctx, d, spec, check)
	switch {
	case errors.Is(err, secure.ErrS3Trust):
		return s.transition(ctx, scope, id, owner, fence, "blocked", observation("s3_trust_reference_changed"))
	case err != nil:
		return s.transition(ctx, scope, id, owner, fence, "retry", observation("s3_receiver_unavailable"))
	}
	defer client.Close()
	refused := func(err error, otherwise string) (*store.Delivery, error) {
		switch {
		case errors.Is(err, secure.ErrS3Denied):
			return s.transition(ctx, scope, id, owner, fence, "blocked", observation("s3_access_denied"))
		case errors.Is(err, secure.ErrS3Credential):
			return s.transition(ctx, scope, id, owner, fence, "blocked", observation("s3_credentials_refused"))
		}
		return s.transition(ctx, scope, id, owner, fence, "retry", observation(otherwise))
	}
	// The key names exactly this delivery. An object there that carries this
	// delivery's own metadata and exactly its bytes was completed by an
	// earlier attempt whose record was lost (a database restored from a
	// backup taken before the completion): record it rather than upload a
	// second copy. Anything else was put by someone else; never replace it.
	if err = client.RequireAbsent(ctx); errors.Is(err, secure.ErrS3Occupied) {
		if object, verr := client.VerifyFinal(ctx); verr == nil {
			return s.reconcileReserved(ctx, scope, id, owner, fence, check, func(d *store.Delivery) json.RawMessage {
				return s3Receipt(d, spec, s3Outcome{ETag: object.ETag, VersionID: object.VersionID}, true)
			})
		}
		return s.transition(ctx, scope, id, owner, fence, "blocked", observation("s3_object_occupied"))
	} else if err != nil {
		return refused(err, "s3_receiver_unavailable")
	}
	upload, err := client.UploadParts(ctx, source)
	if err != nil {
		return refused(err, "s3_parts_incomplete")
	}
	d, err = s.transition(ctx, scope, id, owner, fence, "publishing", observation("s3_complete_intent_committed"))
	if err != nil {
		return nil, err
	}
	ambiguous := func(code string) (*store.Delivery, error) {
		return s.transition(ctx, scope, id, owner, fence, "ambiguous", observation(code))
	}
	if err = check(); err != nil {
		return ambiguous("s3_complete_authority_unconfirmed")
	}
	etag, err := client.Complete(ctx, upload)
	if errors.Is(err, secure.ErrS3Occupied) {
		return ambiguous("s3_complete_refused_key_exists")
	} else if err != nil {
		return ambiguous("s3_complete_outcome_uncertain")
	}
	object, err := client.VerifyFinal(ctx)
	if err != nil || object.ETag != etag {
		return ambiguous("s3_readback_uncertain")
	}
	return s.transition(ctx, scope, id, owner, fence, "succeeded", s3Receipt(d, spec, s3Outcome{ETag: object.ETag, VersionID: object.VersionID, Reused: int64(upload.Reused), Completed: true, NotAfter: client.PeerCertificateNotAfter()}, false))
}

// observeS3 performs only HEAD and GET of the exact key. No upload,
// completion or abort is reachable from here.
func observeS3(ctx context.Context, d *store.Delivery, spec *Definition, check func() error) (*secure.S3Object, error) {
	client, err := s3Client(ctx, d, spec, check)
	if err != nil {
		return nil, err
	}
	defer client.Close()
	return client.VerifyFinal(ctx)
}

package store

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

type AS2ReceiptCapture struct {
	DeliveryID        string    `json:"delivery_id"`
	CapturedRevision  int64     `json:"captured_revision"`
	Fence             int64     `json:"fence"`
	DefinitionHash    string    `json:"definition_hash"`
	ObjectID          string    `json:"object_id"`
	Size              int64     `json:"size_bytes"`
	SHA256            string    `json:"sha256"`
	SignerSHA256      string    `json:"signer_certificate_sha256"`
	VerifiedAt        time.Time `json:"verified_at"`
	TransitionEventID string    `json:"transition_event_id"`
}

type AS2ReceiptEvidence struct {
	Capture     AS2ReceiptCapture
	Observation json.RawMessage `json:"-"`
	SignerDER   []byte          `json:"-"`
}

func (t *Transaction) SaveAS2ReceiptCapture(ctx context.Context, c *AS2ReceiptCapture, signer []byte) error {
	err := t.Tx.QueryRow(ctx, `SELECT changed_event_id::text FROM delivery_intents
		WHERE delivery_id=$1 AND actor_id=$2 AND definition_hash=$3 AND revision=$4`,
		c.DeliveryID, t.Actor, c.DefinitionHash, c.CapturedRevision).Scan(&c.TransitionEventID)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrRevision
	}
	if err != nil {
		return err
	}
	event, err := t.Append(ctx, "AS2ReceiptCaptured", c.DeliveryID, c)
	if err != nil {
		return err
	}
	_, err = t.Tx.Exec(ctx, `INSERT INTO as2_receipt_captures
		(tenant_id,partner_id,actor_id,delivery_id,captured_revision,fence,definition_hash,object_id,
		 size_bytes,sha256,signer_certificate_sha256,signer_certificate_der,verified_at,transition_event_id,captured_event_id)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)`,
		t.Scope.Tenant, t.Scope.Partner, t.Actor, c.DeliveryID, c.CapturedRevision, c.Fence, c.DefinitionHash, c.ObjectID,
		c.Size, c.SHA256, c.SignerSHA256, signer, c.VerifiedAt, c.TransitionEventID, event)
	return err
}

func (t *Transaction) AS2ReceiptCapture(ctx context.Context, id string) (*AS2ReceiptEvidence, error) {
	var result AS2ReceiptEvidence
	c := &result.Capture
	err := t.Tx.QueryRow(ctx, `SELECT a.delivery_id::text,a.captured_revision,a.fence,a.definition_hash,a.object_id::text,
		a.size_bytes,a.sha256,a.signer_certificate_sha256,a.verified_at,a.transition_event_id::text,a.signer_certificate_der,
		e.payload->'observation' FROM as2_receipt_captures a
		JOIN events e ON (e.tenant_id,e.partner_id,e.actor_id,e.event_id,e.resource_id) =
			(a.tenant_id,a.partner_id,a.actor_id,a.transition_event_id,a.delivery_id)
		WHERE a.delivery_id=$1 AND a.actor_id=$2 AND e.kind='DeliveryTransitioned'
			AND e.payload->>'revision'=a.captured_revision::text AND e.payload->>'definition_hash'=a.definition_hash`,
		id, t.Actor).Scan(&c.DeliveryID, &c.CapturedRevision, &c.Fence, &c.DefinitionHash, &c.ObjectID,
		&c.Size, &c.SHA256, &c.SignerSHA256, &c.VerifiedAt, &c.TransitionEventID, &result.SignerDER, &result.Observation)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	c.VerifiedAt = c.VerifiedAt.UTC()
	return &result, nil
}

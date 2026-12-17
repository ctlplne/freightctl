package store

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
)

// OFTP2PreparedFile is an encrypted OFTP2 virtual file sealed once for one
// delivery (migration 130): a custody object holding the exact CMS
// EnvelopedData every attempt sends. The content key is random, so the
// envelope cannot be rebuilt; keeping it means every attempt, restart and
// reconciliation offers the same octets and the signed EERP hashes them.
type OFTP2PreparedFile struct {
	DeliveryID     string `json:"delivery_id"`
	ObjectID       string `json:"object_id"`
	StorageID      string `json:"storage_id"`
	Size           int64  `json:"size_bytes"`
	SHA256         string `json:"sha256"`
	SourceID       string `json:"source_file_id"`
	SourceSHA256   string `json:"source_sha256"`
	DefinitionHash string `json:"definition_hash"`
	RecipientPin   string `json:"recipient_certificate_sha256"`
	Fence          int64  `json:"prepared_fence"`
	Owner          string `json:"prepared_owner"`
	EventID        string `json:"-"`
}

// OFTP2PreparedFile returns this actor's sealed envelope for a delivery.
func (t *Transaction) OFTP2PreparedFile(ctx context.Context, deliveryID string) (*OFTP2PreparedFile, error) {
	a := &OFTP2PreparedFile{}
	err := t.Tx.QueryRow(ctx, `SELECT delivery_id::text,object_id::text,storage_id::text,size_bytes,sha256,source_file_id::text,source_sha256,
		definition_hash,recipient_certificate_sha256,prepared_fence,prepared_owner::text,prepared_event_id::text
		FROM oftp2_prepared_files WHERE delivery_id=$1 AND actor_id=$2`, deliveryID, t.Actor).Scan(&a.DeliveryID, &a.ObjectID, &a.StorageID,
		&a.Size, &a.SHA256, &a.SourceID, &a.SourceSHA256, &a.DefinitionHash, &a.RecipientPin, &a.Fence, &a.Owner, &a.EventID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	return a, err
}

// SaveOFTP2PreparedFile records the sealed envelope with its event in this
// transaction; PostgreSQL checks it against the live lease and contract.
func (t *Transaction) SaveOFTP2PreparedFile(ctx context.Context, a *OFTP2PreparedFile) error {
	event, err := t.Append(ctx, "OFTP2FilePrepared", a.DeliveryID, a)
	if err != nil {
		return err
	}
	a.EventID = event
	_, err = t.Tx.Exec(ctx, `INSERT INTO oftp2_prepared_files(tenant_id,partner_id,actor_id,delivery_id,object_id,storage_id,size_bytes,sha256,
		source_file_id,source_sha256,definition_hash,recipient_certificate_sha256,prepared_fence,prepared_owner,prepared_event_id)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)`, t.Scope.Tenant, t.Scope.Partner, t.Actor, a.DeliveryID, a.ObjectID,
		a.StorageID, a.Size, a.SHA256, a.SourceID, a.SourceSHA256, a.DefinitionHash, a.RecipientPin, a.Fence, a.Owner, event)
	return err
}

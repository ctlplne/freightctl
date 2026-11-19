package store

import (
	"context"
	"encoding/json"
	"errors"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/jackc/pgx/v5"
)

type AS2InboundBinding struct {
	Profile       string `json:"profile"`
	From          string `json:"as2_from"`
	To            string `json:"as2_to"`
	RequestDate   string `json:"request_date"`
	MessageIDHash string `json:"message_id_sha256"`
	RequestHash   string `json:"request_sha256"`
	EnvelopeHash  string `json:"envelope_sha256"`
	MIChash       string `json:"signed_entity_sha256"`
	SenderPin     string `json:"sender_certificate_sha256"`
	RecipientPin  string `json:"recipient_certificate_sha256"`
	ReceiptPin    string `json:"receipt_certificate_sha256"`
	Target        string `json:"virtual_path"`
	StorageID     string `json:"storage_id"`
	Authority     int64  `json:"authority_revision"`
	CallbackRoute string `json:"callback_route_sha256,omitempty"`
}

type AS2InboundReceipt struct {
	ObjectID    string `json:"object_id"`
	Date        string `json:"date"`
	ContentType string `json:"content_type"`
	Size        int64  `json:"size_bytes"`
	SHA256      string `json:"sha256"`
}

type AS2Inbound struct {
	Binding   AS2InboundBinding    `json:"binding"`
	File      File                 `json:"file,omitzero"`
	Held      bool                 `json:"held"`
	Receipt   AS2InboundReceipt    `json:"receipt,omitzero"`
	Rejection *AS2InboundRejection `json:"rejection,omitempty"`
}

type AS2InboundRejection struct {
	ID        string `json:"id"`
	ErrorCode string `json:"error_code"`
}

func (i AS2Inbound) OutcomeID() string {
	if i.Rejection != nil {
		return i.Rejection.ID
	}
	return i.File.ID
}

func (b AS2InboundBinding) Key() string {
	return "as2-in-" + secure.Digest([]byte(b.From+"\x00"+b.To+"\x00"+b.MessageIDHash))
}

func (b AS2InboundBinding) BindMeaning(fileMeaning string) string {
	wire, _ := json.Marshal(b)
	return secure.Digest([]byte("as2-inbound-v1\x00" + fileMeaning + "\x00" + string(wire)))
}

func (t *Transaction) CheckAS2InboundEnvelope(ctx context.Context, b AS2InboundBinding, rejection bool) error {
	// Use the same scope and lock order when competing Message-IDs carry
	// the exact same ciphertext. The unique index also guards raw writes.
	key := t.Scope.Tenant + ":" + t.Scope.Partner + ":as2-envelope:" + b.EnvelopeHash
	if _, err := t.Tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, key); err != nil {
		return err
	}
	request := t.Scope.Tenant + ":" + t.Scope.Partner + ":as2-outcome:" + b.Key()
	if _, err := t.Tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, request); err != nil {
		return err
	}
	var changed bool
	err := t.Tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM as2_inbound_messages
		WHERE tenant_id=$1 AND partner_id=$2 AND (
			(evidence->'binding'->>'envelope_sha256'=$3 AND request_key<>$4)
			OR (request_key=$4 AND (rejection_id IS NOT NULL)<>$5)))`,
		t.Scope.Tenant, t.Scope.Partner, b.EnvelopeHash, b.Key(), rejection).Scan(&changed)
	if err == nil && changed {
		return ErrConflict
	}
	return err
}

func (t *Transaction) AS2Inbound(ctx context.Context, key string) (*AS2Inbound, error) {
	var evidence []byte
	err := t.Tx.QueryRow(ctx, `SELECT evidence FROM as2_inbound_messages WHERE request_key=$1 AND actor_id=$2`, key, t.Actor).Scan(&evidence)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	var record AS2Inbound
	if json.Unmarshal(evidence, &record) != nil || record.Binding.Key() != key {
		return nil, ErrState
	}
	return &record, nil
}

func (t *Transaction) SaveAS2Inbound(ctx context.Context, record *AS2Inbound) error {
	evidence, err := json.Marshal(record)
	if err != nil {
		return err
	}
	kind, resourceID, rejectionID := "AS2InboundAccepted", record.File.ID, ""
	if record.Rejection != nil {
		kind = "AS2InboundRejected"
		resourceID, rejectionID = record.Rejection.ID, record.Rejection.ID
	}
	event, err := t.Append(ctx, kind, resourceID, record)
	if err != nil {
		return err
	}
	r := record.Receipt
	_, err = t.Tx.Exec(ctx, `INSERT INTO as2_inbound_messages
		(tenant_id,partner_id,actor_id,request_key,file_id,object_id,size_bytes,sha256,evidence,event_id,rejection_id)
		VALUES($1,$2,$3,$4,nullif($5,'')::uuid,nullif($6,'')::uuid,nullif($7::bigint,0),nullif($8,''),$9,$10,nullif($11,'')::uuid)`,
		t.Scope.Tenant, t.Scope.Partner, t.Actor, record.Binding.Key(), record.File.ID, r.ObjectID, r.Size, r.SHA256, evidence, event, rejectionID)
	return err
}

func (t *Transaction) AcceptAS2File(ctx context.Context, key, meaning string, f *File, binding AS2InboundBinding) error {
	if key != binding.Key() || !ValidID(binding.StorageID) || binding.Authority != t.AuthorityRevision || t.Root != "/" {
		return ErrState
	}
	return t.accept(ctx, key, meaning, f, "", binding.StorageID, nil, &binding)
}

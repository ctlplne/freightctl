package store

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

type AS2InboundCallback struct {
	FileID            string             `json:"file_id"`
	RequestKey        string             `json:"request_key"`
	State             string             `json:"state"`
	Revision          int64              `json:"revision"`
	Receipt           *AS2InboundReceipt `json:"receipt,omitempty"`
	LeaseOwner        string             `json:"lease_owner,omitempty"`
	LeaseUntil        *time.Time         `json:"lease_until,omitempty"`
	CallbackRoute     string             `json:"callback_route_sha256"`
	OriginalMessageID string             `json:"-"`
	Inbound           AS2Inbound         `json:"-"`
}

func (t *Transaction) CheckAS2InboundCallbackCapacity(ctx context.Context) error {
	var available bool
	err := t.Tx.QueryRow(ctx, `SELECT freightctl_as2_inbound_callback_slot($1,$2,$3)`,
		t.Scope.Tenant, t.Scope.Partner, t.Actor).Scan(&available)
	if err == nil && !available {
		return ErrLimit
	}
	return err
}

func (t *Transaction) QueueAS2InboundCallback(ctx context.Context, b AS2InboundBinding, fileID, originalID string) error {
	job := &AS2InboundCallback{FileID: fileID, RequestKey: b.Key(), State: "awaiting_ack", Revision: 1, CallbackRoute: b.CallbackRoute}
	event, err := t.Append(ctx, "AS2InboundCallbackChanged", fileID, job)
	if err != nil {
		return err
	}
	_, err = t.Tx.Exec(ctx, `INSERT INTO as2_inbound_callbacks
		(tenant_id,partner_id,actor_id,file_id,request_key,original_message_id,state,revision,event_id)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)`, t.Scope.Tenant, t.Scope.Partner, t.Actor, fileID, job.RequestKey,
		originalID, job.State, job.Revision, event)
	return err
}

func (t *Transaction) AS2InboundCallback(ctx context.Context, fileID string, lock bool) (*AS2InboundCallback, error) {
	var job AS2InboundCallback
	var receipt, accepted []byte
	query := `SELECT q.file_id::text,q.request_key,q.state,q.revision,coalesce(q.lease_owner::text,''),
		q.lease_until,q.receipt,q.original_message_id,m.evidence FROM as2_inbound_callbacks q
		JOIN as2_inbound_messages m USING(tenant_id,partner_id,actor_id,file_id,request_key)
		WHERE q.tenant_id=$1 AND q.partner_id=$2 AND q.actor_id=$3 AND q.file_id=$4`
	if lock {
		query += ` FOR UPDATE OF q`
	}
	err := t.Tx.QueryRow(ctx, query, t.Scope.Tenant, t.Scope.Partner, t.Actor, fileID).Scan(&job.FileID, &job.RequestKey,
		&job.State, &job.Revision, &job.LeaseOwner, &job.LeaseUntil, &receipt, &job.OriginalMessageID, &accepted)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if json.Unmarshal(accepted, &job.Inbound) != nil || job.Inbound.File.ID != fileID || job.Inbound.Binding.Key() != job.RequestKey {
		return nil, ErrState
	}
	job.CallbackRoute = job.Inbound.Binding.CallbackRoute
	if len(receipt) != 0 && json.Unmarshal(receipt, &job.Receipt) != nil {
		return nil, ErrState
	}
	return &job, nil
}

func (t *Transaction) SaveAS2InboundCallback(ctx context.Context, job *AS2InboundCallback) error {
	previous := job.Revision
	job.Revision++
	event, err := t.Append(ctx, "AS2InboundCallbackChanged", job.FileID, job)
	if err != nil {
		return err
	}
	tag, err := t.Tx.Exec(ctx, `UPDATE as2_inbound_callbacks
		SET state=$1,revision=$2,lease_owner=nullif($3,'')::uuid,lease_until=$4,receipt=$5,event_id=$6
		WHERE tenant_id=$7 AND partner_id=$8 AND actor_id=$9 AND file_id=$10 AND revision=$11`,
		job.State, job.Revision, job.LeaseOwner, job.LeaseUntil, job.Receipt, event,
		t.Scope.Tenant, t.Scope.Partner, t.Actor, job.FileID, previous)
	if err == nil && tag.RowsAffected() != 1 {
		return ErrRevision
	}
	return err
}

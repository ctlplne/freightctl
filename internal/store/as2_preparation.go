package store

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/jackc/pgx/v5"

	secure "github.com/ctlplne/freightctl/internal/crypto"
)

// AS2Preparation is sealed custody for a future separately authorized send.
// Its journal carries metadata only. ID names the exact ciphertext object.
type AS2Preparation struct {
	ID                 string          `json:"id"`
	Definition         json.RawMessage `json:"definition"`
	DefinitionSHA256   string          `json:"definition_sha256"`
	MessageID          string          `json:"message_id"`
	Date               string          `json:"date"`
	SignedEntitySHA256 string          `json:"signed_entity_sha256"`
	EnvelopeSHA256     string          `json:"envelope_sha256"`
	EnvelopeSize       int64           `json:"envelope_size_bytes"`
}

func (t *Transaction) AS2PreparationReplay(ctx context.Context, key, meaning string) (*AS2Preparation, error) {
	lock := t.Scope.Tenant + ":" + t.Scope.Partner + ":" + t.Actor + ":as2-prepare:" + key
	if _, err := t.Tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, lock); err != nil {
		return nil, err
	}
	value, err := scanAS2Preparation(t.Tx.QueryRow(ctx,
		`SELECT definition_wire,definition_hash,evidence FROM as2_prepared_messages WHERE actor_id=$1 AND request_key=$2`, t.Actor, key))
	if errors.Is(err, ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if value.DefinitionSHA256 != meaning {
		return nil, ErrConflict
	}
	return value, nil
}

func (t *Transaction) AS2Preparation(ctx context.Context, id string) (*AS2Preparation, error) {
	if !ValidID(id) {
		return nil, ErrNotFound
	}
	return scanAS2Preparation(t.Tx.QueryRow(ctx,
		`SELECT definition_wire,definition_hash,evidence FROM as2_prepared_messages WHERE actor_id=$1 AND prepared_id=$2`, t.Actor, id))
}

func scanAS2Preparation(row pgx.Row) (*AS2Preparation, error) {
	var wire, hash string
	var evidence []byte
	if err := row.Scan(&wire, &hash, &evidence); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	var value AS2Preparation
	if json.Unmarshal(evidence, &value) != nil || secure.Digest([]byte(wire)) != hash || value.DefinitionSHA256 != hash {
		return nil, ErrState
	}
	// JSONB reorders object keys. Keep the exact original typed definition for
	// future effect review and wire-hash comparison.
	value.Definition = json.RawMessage(wire)
	return &value, nil
}

func (t *Transaction) SaveAS2Preparation(ctx context.Context, key, file, storage string, value *AS2Preparation) error {
	metadata, err := json.Marshal(value)
	if err != nil {
		return err
	}
	event, err := t.Append(ctx, "AS2MessagePrepared", value.ID, map[string]any{"request_key": key, "preparation": json.RawMessage(metadata)})
	if err != nil {
		return err
	}
	_, err = t.Tx.Exec(ctx, `INSERT INTO as2_prepared_messages
		(tenant_id,partner_id,actor_id,prepared_id,request_key,definition_wire,definition_hash,file_id,storage_id,size_bytes,sha256,evidence,event_id)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)`,
		t.Scope.Tenant, t.Scope.Partner, t.Actor, value.ID, key, string(value.Definition), value.DefinitionSHA256,
		file, storage, value.EnvelopeSize, value.EnvelopeSHA256, metadata, event)
	return err
}

package store

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/jackc/pgx/v5"
)

// OFTPOutboundResponse is one end-to-end response (EERP or NERP) a
// partner station handed to this station while freightctl was calling it,
// kept before freightctl acknowledged it. The fields name the virtual file
// the response is for; it may belong to another delivery than the one
// whose session received it.
type OFTPOutboundResponse struct {
	Command     string `json:"command"`
	StationCode string `json:"station_code"`
	PartnerCode string `json:"partner_code"`
	Dataset     string `json:"dataset"`
	Date        string `json:"date"`
	Time        string `json:"time"`
	SHA256      string `json:"response_sha256"`
	DeliveryID  string `json:"session_delivery_id"`
	// Response is the exact exchange buffer, command letter first.
	Response []byte `json:"-"`
}

// SaveOFTPOutboundResponse keeps one response with its event. Keeping the
// same octets again changes nothing.
func (t *Transaction) SaveOFTPOutboundResponse(ctx context.Context, r *OFTPOutboundResponse) error {
	if len(r.Response) < 2 || len(r.Response) > 65535 || !ValidID(r.DeliveryID) {
		return ErrLimit
	}
	if _, err := t.Tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, t.Scope.Tenant+":"+t.Scope.Partner+":oftp-outbound-response:"+r.SHA256); err != nil {
		return err
	}
	var held bool
	if err := t.Tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM oftp_outbound_responses WHERE response_sha256=$1)`, r.SHA256).Scan(&held); err != nil || held {
		return err
	}
	evidence, err := json.Marshal(r)
	if err != nil {
		return err
	}
	event, err := t.Append(ctx, "OFTPOutboundResponseReceived", r.DeliveryID, r)
	if err != nil {
		return err
	}
	_, err = t.Tx.Exec(ctx, `INSERT INTO oftp_outbound_responses(tenant_id,partner_id,actor_id,response_sha256,response,evidence,event_id)
		VALUES($1,$2,$3,$4,$5,$6,$7)`, t.Scope.Tenant, t.Scope.Partner, t.Actor, r.SHA256, r.Response, evidence, event)
	return err
}

// OFTPOutboundResponses lists the kept responses for one virtual file, at
// most limit, oldest event first.
func (t *Transaction) OFTPOutboundResponses(ctx context.Context, station, partner, dataset, date, clock string, limit int) ([]OFTPOutboundResponse, error) {
	if limit < 1 || limit > 64 {
		return nil, ErrLimit
	}
	rows, err := t.Tx.Query(ctx, `SELECT r.evidence,r.response FROM oftp_outbound_responses r
		WHERE r.evidence->>'station_code'=$1 AND r.evidence->>'partner_code'=$2 AND r.evidence->>'dataset'=$3
		AND r.evidence->>'date'=$4 AND r.evidence->>'time'=$5 ORDER BY r.response_sha256 LIMIT $6`,
		station, partner, dataset, date, clock, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []OFTPOutboundResponse
	for rows.Next() {
		var evidence []byte
		var r OFTPOutboundResponse
		if err = rows.Scan(&evidence, &r.Response); err != nil {
			return nil, err
		}
		if json.Unmarshal(evidence, &r) != nil {
			return nil, ErrState
		}
		out = append(out, r)
	}
	if err = rows.Err(); errors.Is(err, pgx.ErrNoRows) {
		err = nil
	}
	return out, err
}

package delivery

import (
	"context"
	"encoding/json"
	"time"

	"github.com/ctlplne/freightctl/internal/store"
)

const as2ReplayQueued = "as2_contracted_replay_queued"
const as2ReplayAbandoned = "as2_contracted_replay_abandoned"

func validAS2ReceiverContract(contract *store.AS2ReceiverContract, receiptURL string) bool {
	if contract == nil {
		return true
	}
	until, err := time.Parse(time.RFC3339, contract.ReplayUntil)
	return receiptURL == "" && contract.Schema == 1 && as2SHA256.MatchString(contract.DocumentSHA256) &&
		contract.Duplicates == "exact-request-replays-committed-mdn" && err == nil && until.Year() > 0 && !until.IsZero() &&
		until.UTC().Format(time.RFC3339) == contract.ReplayUntil
}

func as2ReplayInWindow(contract *store.AS2ReceiverContract, now time.Time) bool {
	until, err := time.Parse(time.RFC3339, contract.ReplayUntil)
	return err == nil && now.Before(until)
}

func as2ReplayCodeAllowed(observation json.RawMessage) bool {
	var state struct {
		Code string `json:"code"`
	}
	if json.Unmarshal(observation, &state) != nil {
		return false
	}
	switch state.Code {
	case "as2_http_reply_unconfirmed", "as2_signed_mdn_unconfirmed", "as2_receipt_retention_unavailable", "worker_lost_during_publication":
		return true
	}
	return false
}

func queueAS2Replay(ctx context.Context, t *store.Transaction, d *store.Delivery, spec *Definition) error {
	a := spec.AS2
	if !a.valid() || a.ReceiverContract == nil || d.State != "ambiguous" || d.Attempts >= MaxAttempts || !as2ReplayCodeAllowed(d.Observation) {
		return store.ErrState
	}
	if err := t.CheckOutboundDispatch(ctx, d.ID); err != nil {
		return err
	}
	if err := recheckAS2Authority(ctx, t, d.FileID); err != nil {
		return err
	}
	used, err := as2ReplayAuthorized(ctx, t, d, spec)
	if err != nil {
		return err
	}
	if used {
		return store.ErrState
	}
	now, err := t.DatabaseTime(ctx)
	if err != nil {
		return err
	}
	if !as2ReplayInWindow(a.ReceiverContract, now) {
		return store.ErrState
	}
	d.State = "retry"
	d.NextAt = now
	d.Observation = observation(as2ReplayQueued)
	return nil
}

func as2ReplayAuthorized(ctx context.Context, t *store.Transaction, d *store.Delivery, spec *Definition) (bool, error) {
	if spec.AS2 == nil || spec.AS2.ReceiverContract == nil {
		return false, nil
	}
	return t.AS2ReplayAuthorized(ctx, d)
}

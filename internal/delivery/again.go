package delivery

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/ctlplne/freightctl/internal/store"
)

// MaxAttempts is how often a delivery is tried before it gives up; migration
// 208 holds the same number, and migration 213 for collections. With the pauses
// of RetryPause that takes about a day, so a partner's outage of some hours costs
// nobody anything.
const MaxAttempts = 60

const exhausted = "attempt_budget_exhausted"

// RetryPause is how long a delivery or a collection waits after its nth attempt:
// two seconds, then twice as long each time, and at most half an hour.
func RetryPause(attempts int) time.Duration {
	return min(time.Second<<min(max(attempts, 1), 11), 30*time.Minute)
}

// TryAgain does what the owner of a delivery means by "try again", in memory;
// the caller journals it. A waiting delivery is due now. One that used up its
// attempts starts a new round. Neither can deliver a file twice: a delivery
// waits or gives up only if no attempt got as far as publishing. One that may
// have published is ambiguous, and is refused here.
func TryAgain(ctx context.Context, t *store.Transaction, d *store.Delivery) error {
	now, err := t.DatabaseTime(ctx)
	if err != nil {
		return err
	}
	switch {
	case d.State == "retry":
		d.NextAt = now
	case d.State == "blocked" && Code(d) == exhausted:
		if spent, err := consentSpent(ctx, t, d); err != nil {
			return err
		} else if spent {
			return store.ErrDispatchApproval
		}
		d.State, d.Attempts, d.NextAt, d.Observation = "queued", 0, now, observation("retry_requested")
		clearLease(d)
	default:
		return store.ErrState
	}
	return nil
}

// consentSpent says whether a delivery has used up the attempts that a second
// person agreed to. It is counted over its whole life, so a new round cannot
// stretch that consent; the file needs a new delivery and a new one.
func consentSpent(ctx context.Context, t *store.Transaction, d *store.Delivery) (bool, error) {
	allowed, err := t.DispatchAttempts(ctx, d.ID)
	return allowed > 0 && d.Fence >= int64(allowed), err
}

// Code is the reason a delivery's last step gave, such as
// receiver_connection_failed.
func Code(d *store.Delivery) string {
	var o struct {
		Code string `json:"code"`
	}
	_ = json.Unmarshal(d.Observation, &o)
	return o.Code
}

// due is when a waiting delivery is tried again, or nil if none waits.
func due(d *store.Delivery) *time.Time {
	if d.State != "retry" {
		return nil
	}
	at := d.NextAt.UTC()
	return &at
}

// NotReached says whether an attempt ended because the server itself could
// not be reached. Then another delivery to the same server need not ring
// again right away. A refused identity is not among these: two deliveries can
// pin different keys for one address.
func NotReached(code string) bool {
	switch code {
	case "receiver_connection_failed", "network_not_allowed", "receiver_name_unknown":
		return true
	}
	return strings.HasSuffix(code, "_receiver_unavailable")
}

// ErrBusy says that every sending place of this installation is taken. It is
// no fault of the delivery, whose turn comes as soon as a place is free.
var ErrBusy = fmt.Errorf("every sending place is taken: %w", store.ErrLimit)

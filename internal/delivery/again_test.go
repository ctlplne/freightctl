package delivery

import (
	"testing"
	"time"
)

// A partner's outage of some hours costs nobody a delivery, and one that is
// back is noticed within half an hour.
func TestTheAttemptsLastForAboutADay(t *testing.T) {
	if retryPause(1) != 2*time.Second || retryPause(2) != 4*time.Second || retryPause(10) != 1024*time.Second {
		t.Fatal("the first pauses", retryPause(1), retryPause(2), retryPause(10))
	}
	total := time.Duration(0)
	for n := 1; n < MaxAttempts; n++ {
		pause := retryPause(n)
		if pause < 2*time.Second || pause > 30*time.Minute || n > 1 && pause < retryPause(n-1) {
			t.Fatal("the pause after attempt", n, pause)
		}
		total += pause
	}
	if total < 24*time.Hour || total > 30*time.Hour || retryPause(0) != 2*time.Second || retryPause(1000) != 30*time.Minute {
		t.Fatal("all pauses together", total)
	}
}

func TestOnlyAnUnreachedServerIsLeftAloneForAWhile(t *testing.T) {
	for code, want := range map[string]bool{"receiver_connection_failed": true, "network_not_allowed": true, "receiver_name_unknown": true, "s3_receiver_unavailable": true, "graph_receiver_unavailable": true,
		"receiver_host_key_changed": false, "receiver_certificate_expired": false, "source_not_verified": false, "": false} {
		if NotReached(code) != want {
			t.Error(code, !want)
		}
	}
}

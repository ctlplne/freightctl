package delivery

import (
	"testing"
	"time"
)

// A partner's outage of some hours costs nobody a delivery, and one that is
// back is noticed within half an hour.
func TestTheAttemptsLastForAboutADay(t *testing.T) {
	if RetryPause(1) != 2*time.Second || RetryPause(2) != 4*time.Second || RetryPause(10) != 1024*time.Second {
		t.Fatal("the first pauses", RetryPause(1), RetryPause(2), RetryPause(10))
	}
	total := time.Duration(0)
	for n := 1; n < MaxAttempts; n++ {
		pause := RetryPause(n)
		if pause < 2*time.Second || pause > 30*time.Minute || n > 1 && pause < RetryPause(n-1) {
			t.Fatal("the pause after attempt", n, pause)
		}
		total += pause
	}
	if total < 24*time.Hour || total > 30*time.Hour || RetryPause(0) != 2*time.Second || RetryPause(1000) != 30*time.Minute {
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

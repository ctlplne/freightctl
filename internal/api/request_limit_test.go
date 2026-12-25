package api

import (
	"testing"
	"time"
)

// The server answers a request within ninety seconds or not at all, however
// large the file is that an attempt inside the request sends.
func TestAnAttemptInsideARequestLeavesTimeToAnswer(t *testing.T) {
	for _, size := range []int64{0, 64 << 20, 1 << 30} {
		if limit := requestLimit(size); limit < 30*time.Second || limit > 85*time.Second {
			t.Error(size, "bytes have", limit)
		}
	}
}

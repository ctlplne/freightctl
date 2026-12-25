package pace

import (
	"errors"
	"testing"
	"time"
)

func TestAYesIsTrustedForAMomentAndANoNever(t *testing.T) {
	asked, refusal := 0, error(nil)
	check := Sparingly(func() error { asked++; return refusal })
	for range 1000 {
		if err := check(); err != nil {
			t.Fatal(err)
		}
	}
	if asked != 1 {
		t.Fatal("asked", asked, "times at once")
	}
	refusal = errors.New("the lease is gone")
	time.Sleep(300 * time.Millisecond)
	for range 3 {
		if err := check(); err != refusal {
			t.Fatal("a refusal was not heard", err)
		}
	}
	if asked != 4 {
		t.Fatal("a refusal was kept instead of asking again:", asked)
	}
}

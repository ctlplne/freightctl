package ftpsclient

import (
	"testing"

	"github.com/ctlplne/freightctl/internal/pace"
)

// Between the pieces of a file a yes may be trusted for a moment. Before a
// command, such as the rename that makes a file visible, it is asked anew
// every time.
func TestCommandsAskEveryTime(t *testing.T) {
	asked := 0
	guard := func() error { asked++; return nil }
	c := &Client{ctx: t.Context(), guard: guard, sparing: pace.Sparingly(guard)}
	for range 3 {
		if err := c.glance(); err != nil {
			t.Fatal(err)
		}
	}
	if asked != 1 {
		t.Fatal("between pieces it asked", asked, "times at once")
	}
	for range 3 {
		if err := c.check(); err != nil {
			t.Fatal(err)
		}
	}
	if asked != 4 {
		t.Fatal("before commands it asked", asked-1, "times for three commands")
	}
}

package ftpsd

import (
	"errors"
	"testing"

	"github.com/ctlplne/freightctl/internal/admission"
)

// An AS3 message holds the memory of the bytes that have arrived. One that
// needs more than there is gets 450, "try again", both for the bytes and at
// its end.
func TestAnAS3MessageWithoutMemoryIsSentBackForNow(t *testing.T) {
	memory := admission.NewMemory(100)
	slow, large := &as3Upload{held: memory.Hold()}, &as3Upload{held: memory.Hold()}
	if _, err := slow.WriteAt(make([]byte, 10), 0); err != nil {
		t.Fatal(err)
	}
	if _, err := large.WriteAt(make([]byte, 90), 0); err != nil {
		t.Fatal("a slow message kept memory it does not use:", err)
	}
	_, err := large.WriteAt(make([]byte, 1), 90)
	var reply storageReply
	if !errors.As(err, &reply) || reply.code != 450 {
		t.Fatal("beyond the memory:", err)
	}
	large.held.Release()
	if _, err := slow.WriteAt(make([]byte, 90), 10); err != nil {
		t.Fatal("memory that was given back:", err)
	}
	x := &transfer{fs: &filesystem{open: map[*transfer]struct{}{}}, as3: large, failure: err, leave: func() {}}
	if end := x.closeAS3(); !errors.As(end, &reply) || reply.code != 450 {
		t.Fatal("the end of the refused message:", end)
	}
}

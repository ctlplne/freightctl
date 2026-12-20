package main

import (
	"bytes"
	"errors"
	"testing"

	"github.com/ctlplne/freightctl/internal/portability"
)

// An MDN fills one estate member at most: a write past it is refused
// before anything is kept, so the export can name it as too_large and the
// single as2-mdn-export, which has no such bound, still writes it.
func TestMemberBufferStopsAtOneEstateMember(t *testing.T) {
	var fits memberBuffer
	if n, err := fits.Write(bytes.Repeat([]byte("a"), portability.MaxEstateMemberBytes)); err != nil || n != portability.MaxEstateMemberBytes {
		t.Fatal("a member-sized MDN was refused", n, err)
	}
	if n, err := fits.Write([]byte("b")); !errors.Is(err, errMDNTooLarge) || n != 0 || fits.Len() != portability.MaxEstateMemberBytes {
		t.Fatal("a byte past one member was kept", n, err)
	}
	var over memberBuffer
	if n, err := over.Write(bytes.Repeat([]byte("a"), portability.MaxEstateMemberBytes+1)); !errors.Is(err, errMDNTooLarge) || n != 0 || over.Len() != 0 {
		t.Fatal("an MDN larger than a member was kept", n, err)
	}
}

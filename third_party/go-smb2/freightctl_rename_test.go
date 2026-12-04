package smb2

import (
	"testing"

	"github.com/cloudsoda/go-smb2/internal/utf16le"
)

// TestFreightctlRenameNoReplaceAsksTheServerNotToReplace checks the encoded
// FileRenameInformation: byte 0 is ReplaceIfExists. RenameNoReplace must
// send 0 so the server refuses with STATUS_OBJECT_NAME_COLLISION; the
// upstream Rename keeps sending 1.
func TestFreightctlRenameNoReplaceAsksTheServerNotToReplace(t *testing.T) {
	for replace, want := range map[uint8]byte{0: 0, 1: 1} {
		info := renameInformation(`dir\final.csv`, replace, utf16le.MapCharsNone)
		p := make([]byte, info.Size())
		info.Encode(p)
		if p[0] != want || p[16] != byte(2*len(`dir\final.csv`)) {
			t.Fatalf("replace %d encoded %x", replace, p[:20])
		}
	}
}

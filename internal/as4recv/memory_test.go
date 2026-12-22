package as4recv

import (
	"bytes"
	"errors"
	"testing"

	"github.com/ctlplne/freightctl/internal/admission"
	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/custody"
)

// An encrypted payload is opened in memory. When messages that are arriving
// hold all of it, one more is not read to its end, nor opened into a second
// copy, but sent back for now.
func TestAnEncryptedPayloadNeedsMemory(t *testing.T) {
	h := &Handler{custody: &custody.Service{MaxFile: 1 << 20}}
	for name, memory := range map[string]int64{"while it arrives": 50, "for its plaintext": 150} {
		m := admission.NewMemory(memory)
		held := m.Hold()
		source := bytes.NewReader(make([]byte, 100))
		if _, err := h.decrypt(&secure.AS4Request{Attachment: source}, held); !errors.Is(err, admission.ErrMemory) {
			t.Fatal(name, err)
		}
		held.Release()
		if m.Hold().Take(int(memory)) != nil {
			t.Fatal(name, "- memory was not given back")
		}
	}
}

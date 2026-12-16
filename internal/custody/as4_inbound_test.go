package custody

import (
	"strings"
	"testing"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
)

func TestAS4InboundBindingNamesItsChannelExactlyWhenPulled(t *testing.T) {
	actor := "33333333-3333-4333-8333-333333333333"
	base := store.AS4InboundBinding{PayloadSHA256: strings.Repeat("a", 64), Target: "/inbound/x.bin", Authority: 1}
	for name, tc := range map[string]struct {
		profile, compression, mpc string
		want                      bool
	}{
		"push":                      {store.AS4ReceiveProfile, "", "", true},
		"push gzip":                 {store.AS4ReceiveGzipProfile, secure.AS4Gzip, "", true},
		"pull":                      {store.AS4PullProfile, "", "urn:freightctl:mpc:acme", true},
		"pull gzip":                 {store.AS4PullGzipProfile, secure.AS4Gzip, "urn:freightctl:mpc:acme", true},
		"push naming a channel":     {store.AS4ReceiveProfile, "", "urn:freightctl:mpc:acme", false},
		"pull naming no channel":    {store.AS4PullProfile, "", "", false},
		"pull with a loose channel": {store.AS4PullProfile, "", "urn:x y", false},
		"pull gzip uncompressed":    {store.AS4PullGzipProfile, "", "urn:freightctl:mpc:acme", false},
		"pull plain compressed":     {store.AS4PullProfile, secure.AS4Gzip, "urn:freightctl:mpc:acme", false},
	} {
		b := base
		b.Profile, b.Compression, b.MPC = tc.profile, tc.compression, tc.mpc
		if got := validAS4InboundBinding(b, actor); got != tc.want {
			t.Errorf("%s: %v, want %v", name, got, tc.want)
		}
	}
}

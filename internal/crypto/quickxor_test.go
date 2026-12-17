package crypto

import (
	"encoding/base64"
	"math/rand/v2"
	"testing"
)

func TestQuickXorHashKnownValues(t *testing.T) {
	for _, v := range []struct{ in, want string }{
		{"", "AAAAAAAAAAAAAAAAAAAAAAAAAAA="},
		{"Sg==", "SgAAAAAAAAAAAAAAAQAAAAAAAAA="},
	} {
		in, _ := base64.StdEncoding.DecodeString(v.in)
		h := NewQuickXorHash()
		h.Write(in)
		if got := QuickXorBase64(h); got != v.want {
			t.Fatalf("%q: %s, want %s", v.in, got, v.want)
		}
	}
}

// Writing in any split gives the same value as writing at once.
func TestQuickXorHashSplitWrites(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	data := make([]byte, 5000)
	for i := range data {
		data[i] = byte(r.Uint32())
	}
	whole := NewQuickXorHash()
	whole.Write(data)
	for _, step := range []int{1, 7, 159, 160, 161, 1000} {
		h := NewQuickXorHash()
		for i := 0; i < len(data); i += step {
			h.Write(data[i:min(i+step, len(data))])
		}
		if QuickXorBase64(h) != QuickXorBase64(whole) {
			t.Fatalf("split %d differs", step)
		}
	}
}

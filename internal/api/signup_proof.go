package api

import (
	"regexp"
	"strconv"
	"strings"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
	"github.com/ctlplne/freightctl/internal/store"
)

// Sign-up proof of work: a public sign-up form can be reached by anyone who
// holds its link, so each request must carry a small proof that the sender
// spent some computing on exactly that request. The sender searches for a
// nonce that makes SHA-256 over the form, a ten-minute window, the
// request's own key and contents, and the nonce start with signupProofBits
// zero bits. That takes a browser a fraction of a second, costs a script
// the same for every request it sends, and costs the server one hash to
// check, before any database work. No secret is involved: the proof is
// bound to the request itself, so a solution cannot be reused for another
// request, and the window keeps it from being prepared long in advance.
// web/src/crypto.ts signupProof builds the same bytes.
const (
	signupProofBits   = store.MinSignupProofBits
	signupProofWindow = 600
)

var proofNonce = regexp.MustCompile(`^[0-9a-z]{1,32}$`)

// signupProofMessage encodes each field as a netstring (byte length,
// colon, bytes, comma), so no field can be mistaken for another.
func signupProofMessage(form string, window int64, in registrationSubmitRequest) []byte {
	var b strings.Builder
	for _, field := range []string{"freightctl-signup-proof-v1", form, strconv.FormatInt(window, 10), in.Key, in.Name, in.Email, in.Organization, in.Message, in.ProofNonce} {
		b.WriteString(strconv.Itoa(len(field)))
		b.WriteByte(':')
		b.WriteString(field)
		b.WriteByte(',')
	}
	return []byte(b.String())
}

// leadingZeroBits counts the zero bits at the start of a lowercase hex digest.
func leadingZeroBits(hex string) int {
	bits := 0
	for _, c := range hex {
		var v int
		switch {
		case c >= '0' && c <= '9':
			v = int(c - '0')
		case c >= 'a' && c <= 'f':
			v = int(c-'a') + 10
		default:
			return bits
		}
		if v == 0 {
			bits += 4
			continue
		}
		for mask := 8; mask > 0 && v&mask == 0; mask >>= 1 {
			bits++
		}
		return bits
	}
	return bits
}

// signupProofStrength checks a proof for the current ten-minute window or
// one either side of it (a sender's clock may be a little off) and returns
// how many leading zero bits it has, or -1. It costs one hash and no
// database work: the floor is checked here, and the form's current
// difficulty, which can be higher under load, when the request is saved.
func signupProofStrength(now time.Time, form string, in registrationSubmitRequest) int {
	current := now.Unix() / signupProofWindow
	if in.ProofWindow < current-1 || in.ProofWindow > current+1 || !proofNonce.MatchString(in.ProofNonce) {
		return -1
	}
	bits := leadingZeroBits(secure.Digest(signupProofMessage(form, in.ProofWindow, in)))
	if bits < signupProofBits {
		return -1
	}
	return bits
}

// validSignupProof accepts a proof that meets the floor.
func validSignupProof(now time.Time, form string, in registrationSubmitRequest) bool {
	return signupProofStrength(now, form, in) >= 0
}

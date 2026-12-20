package api

import (
	"strconv"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
)

// solveSignupProof finds a proof for a request, as a browser does.
func solveSignupProof(now time.Time, form string, in *registrationSubmitRequest) {
	in.ProofWindow = now.Unix() / signupProofWindow
	for n := 0; ; n++ {
		in.ProofNonce = strconv.FormatInt(int64(n), 36)
		if leadingZeroBits(secure.Digest(signupProofMessage(form, in.ProofWindow, *in))) >= signupProofBits {
			return
		}
	}
}

// solveSignupProofWith finds a proof with at least bits leading zero bits,
// or, when exact, with exactly that many (to send one just too weak).
func solveSignupProofWith(now time.Time, form string, in *registrationSubmitRequest, bits int, exact bool) {
	in.ProofWindow = now.Unix() / signupProofWindow
	for n := 0; ; n++ {
		in.ProofNonce = strconv.FormatInt(int64(n), 36)
		got := leadingZeroBits(secure.Digest(signupProofMessage(form, in.ProofWindow, *in)))
		if got == bits || (!exact && got > bits) {
			return
		}
	}
}

// The browser's signupProof (web/tests/guest-registration.test.mjs) must
// hash exactly these bytes.
func TestSignupProofBindsTheFormWindowKeyAndContents(t *testing.T) {
	form := "3f2c8a10-5d4e-4b7a-9c1d-2e6f7a8b9c0d"
	vector := registrationSubmitRequest{Key: "dana-1", Name: "Dana Süpplier", Email: "dana@supplier.example", Organization: "Supplier Ltd",
		Message: "Monthly invoices <for> Acme.\nThank you.", ProofNonce: "z9"}
	if got := secure.Digest(signupProofMessage(form, 2970000, vector)); got != "5af22662d36a4f818c0cf3c584db6093dab7c21f048cf66a3606f207a263cda6" {
		t.Fatal("the proof message differs from the browser's", got)
	}
	for hex, want := range map[string]int{"ffff": 0, "7fff": 1, "0fff": 4, "00ff": 8, "0001": 15, "0000": 16, "0000f": 16} {
		if got := leadingZeroBits(hex); got != want {
			t.Errorf("leadingZeroBits(%q) = %d, want %d", hex, got, want)
		}
	}
	now := time.Unix(1_782_000_000, 0)
	in := vector
	solveSignupProof(now, form, &in)
	if !validSignupProof(now, form, in) {
		t.Fatal("a solved proof was refused")
	}
	if !validSignupProof(now.Add(signupProofWindow*time.Second), form, in) || validSignupProof(now.Add(3*signupProofWindow*time.Second), form, in) {
		t.Fatal("the window tolerance is not one window either side")
	}
	for name, edit := range map[string]func(*registrationSubmitRequest){
		"another name":    func(r *registrationSubmitRequest) { r.Name = "Eve" },
		"another message": func(r *registrationSubmitRequest) { r.Message += "!" },
		"another key":     func(r *registrationSubmitRequest) { r.Key = "dana-2" },
		"a bad nonce":     func(r *registrationSubmitRequest) { r.ProofNonce = "Z!" },
		"no nonce":        func(r *registrationSubmitRequest) { r.ProofNonce = "" },
	} {
		bad := in
		edit(&bad)
		if validSignupProof(now, form, bad) {
			t.Errorf("%s kept the proof valid", name)
		}
	}
	if validSignupProof(now, "9e8d7c6b-5a4f-4e3d-8c2b-1a0f9e8d7c6b", in) {
		t.Fatal("a proof was valid for another form")
	}
}

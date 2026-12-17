package oftp

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

// fakeAuth "seals" a challenge by prefixing the holder's name; only the
// named holder opens it. Real sealing is CMS in internal/crypto.
type fakeAuth struct {
	own, partner string
	lie          bool // answer with the wrong octets
}

func (f fakeAuth) Challenge() ([]byte, func([]byte) bool, error) {
	plain := bytes.Repeat([]byte{byte(len(f.partner))}, AuthChallengeSize)
	return append([]byte(f.partner+":"), plain...), func(r []byte) bool { return bytes.Equal(r, plain) }, nil
}

func (f fakeAuth) Answer(ch []byte) ([]byte, error) {
	name, plain, ok := bytes.Cut(ch, []byte(":"))
	if !ok || string(name) != f.own {
		return nil, errors.New("not addressed to this station")
	}
	if f.lie {
		return bytes.Repeat([]byte{0xee}, AuthChallengeSize), nil
	}
	return plain, nil
}

func TestSecureAuthenticationBothWays(t *testing.T) {
	responder := func(a Authenticator) ResponderConfig {
		return ResponderConfig{OwnCode: "O0013000000FREIGHTCTL", OwnPassword: []byte("OWNPW"), PartnerCode: "O0013000000PARTNER",
			PartnerPassword: func(p []byte) bool { return string(p) == "PARTNER1" }, BufferSize: 2048, Credit: 2, Timeout: 5_000_000_000, Auth: a}
	}
	initiator := func(a Authenticator) InitiatorConfig {
		c := callerConfig()
		c.Auth = a
		return c
	}
	content := []byte("AUTHENTICATED;4711\r\n")
	offer := func() *Offer {
		return &Offer{SFID: testSFID(), Data: bytes.NewReader(content), Units: int64(len(content))}
	}
	// Both require it and both hold their keys: the file goes through.
	recv := &fakeReceiver{files: map[string][]byte{}}
	var eerps int
	out, err, served := call(t, recv, responder(fakeAuth{own: "fc", partner: "partner"}), initiator(fakeAuth{own: "partner", partner: "fc"}), offer(), acceptAll(&eerps))
	if err != nil || served != nil || !out.Authenticated || !out.Accepted || !bytes.Equal(recv.files["INVOICES.CSV"], content) {
		t.Fatalf("authenticated session: %+v %v %v", out, err, served)
	}
	for name, tc := range map[string]struct {
		r         Authenticator
		i         Authenticator
		initiator string // in the initiator's error
		responder string // in the responder's error
	}{
		"initiator lies":      {fakeAuth{own: "fc", partner: "partner"}, fakeAuth{own: "partner", partner: "fc", lie: true}, "ESID 11", "ESID 11"},
		"responder lies":      {fakeAuth{own: "fc", partner: "partner", lie: true}, fakeAuth{own: "partner", partner: "fc"}, "ESID 11", "ESID 11"},
		"wrong initiator key": {fakeAuth{own: "fc", partner: "partner"}, fakeAuth{own: "impostor", partner: "fc"}, "ESID 12", "ESID 12"},
		"only the responder":  {fakeAuth{own: "fc", partner: "partner"}, nil, "ESID 12", "ESID 12"},
		"only the initiator":  {nil, fakeAuth{own: "partner", partner: "fc"}, "ESID 12", "ESID 12"},
	} {
		recv := &fakeReceiver{files: map[string][]byte{}}
		out, err, served := call(t, recv, responder(tc.r), initiator(tc.i), offer(), acceptAll(&eerps))
		if err == nil || served == nil || !strings.Contains(err.Error(), tc.initiator) || !strings.Contains(served.Error(), tc.responder) ||
			out.Accepted || len(recv.files) != 0 {
			t.Errorf("%s: initiator %v, responder %v, outcome %+v", name, err, served, out)
		}
	}
	// Encodings: lengths must match exactly.
	if _, err := ParseAUCH([]byte{CmdAUCH, 0, 5, 1, 2}); err == nil {
		t.Error("short AUCH accepted")
	}
	if _, err := ParseAURP(append([]byte{CmdAURP}, make([]byte, 19)...)); err == nil {
		t.Error("19-octet AURP accepted")
	}
}

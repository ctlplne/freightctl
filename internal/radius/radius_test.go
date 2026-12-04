package radius

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	secure "github.com/ctlplne/freightctl/internal/crypto"
)

// reply builds a server reply the way RFC 2865/3579 define it, so the
// decoder's checks can be exercised one by one.
func reply(code, id byte, request []byte, attrs []attribute, sign bool, mutate func([]byte)) []byte {
	out := make([]byte, 20)
	out[0], out[1] = code, id
	at := -1
	if sign {
		out = append(out, attrMessageAuthenticator, 18)
		at = len(out)
		out = append(out, make([]byte, 16)...)
	}
	for _, a := range attrs {
		out = append(out, a.kind, byte(len(a.value)+2))
		out = append(out, a.value...)
	}
	binary.BigEndian.PutUint16(out[2:4], uint16(len(out)))
	copy(out[4:20], request)
	if at >= 0 {
		copy(out[at:], secure.RADIUSMessageAuthenticator(radsecSecret, out))
	}
	copy(out[4:20], secure.RADIUSResponseAuthenticator(radsecSecret, out, request))
	if mutate != nil {
		mutate(out)
	}
	return out
}

func TestRequestCarriesValidMessageAuthenticator(t *testing.T) {
	auth := []byte("0123456789abcdef")
	data, err := encodeRequest(7, auth, []attribute{{attrUserName, []byte("ana")}})
	if err != nil || data[0] != codeAccessRequest || data[1] != 7 || data[20] != attrMessageAuthenticator {
		t.Fatal(data, err)
	}
	check := append([]byte(nil), data...)
	copy(check[22:38], make([]byte, 16))
	if !secure.RADIUSEqual(secure.RADIUSMessageAuthenticator(radsecSecret, check), data[22:38]) {
		t.Fatal("request Message-Authenticator")
	}
	if _, err = encodeRequest(7, auth, []attribute{{attrUserName, make([]byte, 254)}}); !errors.Is(err, ErrInput) {
		t.Fatal("oversized attribute")
	}
}

func TestReplyChecks(t *testing.T) {
	request := []byte("0123456789abcdef")
	good := []attribute{{attrClass, []byte("freightctl-operators")}, {attrReplyMessage, []byte("ok")}}
	if p, err := decodeReply(reply(codeAccessAccept, 9, request, good, true, nil), 9, request); err != nil || p.code != codeAccessAccept || len(p.values(attrClass)) != 1 {
		t.Fatal(p, err)
	}
	for name, data := range map[string][]byte{
		"unsigned":          reply(codeAccessAccept, 9, request, good, false, nil),
		"other identifier":  reply(codeAccessAccept, 8, request, good, true, nil),
		"forged authority":  reply(codeAccessAccept, 9, []byte("fedcba9876543210"), good, true, nil),
		"accounting answer": reply(5, 9, request, good, true, nil),
		"tampered class":    reply(codeAccessAccept, 9, request, good, true, func(b []byte) { b[len(b)-5] ^= 1 }),
		"bad signature":     reply(codeAccessAccept, 9, request, good, true, func(b []byte) { b[25] ^= 1 }),
		"two signatures":    reply(codeAccessAccept, 9, request, append(good, attribute{attrMessageAuthenticator, make([]byte, 16)}), true, nil),
		"length mismatch":   reply(codeAccessAccept, 9, request, good, true, func(b []byte) { b[3]-- }),
		// Each authenticator alone: a valid Message-Authenticator under a
		// wrong Response Authenticator, and the reverse.
		"response authenticator": reply(codeAccessAccept, 9, request, good, true, func(b []byte) { b[4] ^= 1 }),
		"message authenticator only": reply(codeAccessAccept, 9, request, good, true, func(b []byte) {
			b[25] ^= 1
			copy(b[4:20], secure.RADIUSResponseAuthenticator(radsecSecret, b, request))
		}),
	} {
		if _, err := decodeReply(data, 9, request); !errors.Is(err, ErrServer) {
			t.Fatal("accepted", name)
		}
	}
	// An attribute whose length runs past the packet end.
	bad := reply(codeAccessAccept, 9, request, []attribute{{attrClass, []byte("x")}}, true, nil)
	bad[len(bad)-2] = 40
	if _, err := decodeReply(bad, 9, request); !errors.Is(err, ErrServer) {
		t.Fatal("overrunning attribute")
	}
}

func TestPromptIsPlainText(t *testing.T) {
	if got := prompt([][]byte{[]byte("Enter code\r\n<b>"), []byte("\x00now\x7f")}); got != "Enter code<b>now" {
		t.Fatalf("%q", got)
	}
	if got := prompt([][]byte{[]byte(strings.Repeat("a", 400))}); len(got) != 256 {
		t.Fatal(len(got))
	}
}

func TestConfigRefusesUnpinnedOrNamedEndpoints(t *testing.T) {
	base := `{"schema_version":1,"tenant":"11111111-1111-4111-8111-111111111111","partner":"22222222-2222-4222-8222-222222222222",
"address":"127.0.0.1:2083","server_name":"radius.freightctl.test","ca_file":"/ca.pem","client_certificate_file":"/c.pem",
"client_key_reference":"/k.pem","manager_token_reference":"/m","roles":[{"group":"ops","permissions":["read"],"namespace_root":"/"}]}`
	c, err := ParseConfig(strings.NewReader(base))
	if err != nil || c.NASIdentifier != "freightctl" || c.AccountLifetime != 900 {
		t.Fatal(c, err)
	}
	for name, change := range map[string][2]string{
		"dns address":   {`"127.0.0.1:2083"`, `"localhost:2083"`},
		"any address":   {`"127.0.0.1:2083"`, `"0.0.0.0:2083"`},
		"no ca":         {`"ca_file":"/ca.pem"`, `"ca_file":""`},
		"no client key": {`"client_key_reference":"/k.pem"`, `"client_key_reference":""`},
		"server name":   {`"radius.freightctl.test"`, `"RADIUS_x"`},
		"unknown field": {`"schema_version":1`, `"schema_version":1,"secret":"x"`},
	} {
		if _, err := ParseConfig(strings.NewReader(strings.Replace(base, change[0], change[1], 1))); err == nil {
			t.Fatal("accepted", name)
		}
	}
}

func TestAnswerConsumesUnknownAndExpiredChallenges(t *testing.T) {
	now := time.Now()
	a := &Authenticator{challenges: map[string]*pending{}, failures: map[string]*failures{}, now: func() time.Time { return now }}
	r, err := a.remember("ana", []byte("state"), 1, "Enter code")
	if err != nil || len(r.Challenge.Token) != 64 || r.Challenge.Prompt != "Enter code" || len(a.challenges) != 1 {
		t.Fatal(r, err)
	}
	if _, err = a.Answer(context.Background(), strings.Repeat("0", 64), []byte("123456"), "k"); !errors.Is(err, ErrChallengeUnknown) {
		t.Fatal("unknown token", err)
	}
	now = now.Add(challengeTTL)
	if _, err = a.Answer(context.Background(), r.Challenge.Token, []byte("123456"), "k"); !errors.Is(err, ErrChallengeUnknown) {
		t.Fatal("expired token", err)
	}
	if len(a.challenges) != 0 {
		t.Fatal("an expired token was not consumed")
	}
	if _, err = a.Answer(context.Background(), "short", []byte("123456"), "k"); !errors.Is(err, ErrInput) {
		t.Fatal("malformed token", err)
	}
}

func TestClassesAreBoundedPrintableGroupNames(t *testing.T) {
	accept := func(values ...string) *packet {
		p := &packet{code: codeAccessAccept}
		for _, v := range values {
			p.attributes = append(p.attributes, attribute{attrClass, []byte(v)}, attribute{attrReplyMessage, []byte("not a group")})
		}
		return p
	}
	if got, err := classes(accept("freightctl-operators", "cn=ops,dc=x")); err != nil || len(got) != 2 || got[1] != "cn=ops,dc=x" {
		t.Fatal(got, err)
	}
	if got, err := classes(accept()); err != nil || len(got) != 0 {
		t.Fatal(got, err)
	}
	many := make([]string, 65)
	for i := range many {
		many[i] = "g"
	}
	for name, values := range map[string][]string{
		"space":   {"freightctl operators"},
		"control": {"ops\x00admin"},
		"newline": {"ops\nadmin"},
		"high":    {"ops\xff"},
		"65":      many,
	} {
		if _, err := classes(accept(values...)); !errors.Is(err, ErrServer) {
			t.Fatal("accepted", name)
		}
	}
}

// A pooled connection the server already dropped fails with no reply byte,
// which allows one resend; any reply byte makes the failure final.
func TestRoundTripReportsWhetherTheServerAnswered(t *testing.T) {
	request := []byte("0123456789abcdef")
	data, err := encodeRequest(3, request, []attribute{{attrUserName, []byte("ana")}})
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		send     []byte
		answered bool
		ok       bool
	}{
		"dropped": {nil, false, false},
		"partial": {[]byte{2, 3}, true, false},
		"reply":   {reply(codeAccessReject, 3, request, nil, true, nil), true, true},
		"forged":  {reply(codeAccessReject, 3, request, nil, true, func(b []byte) { b[4] ^= 1 }), true, false},
	} {
		client, server := net.Pipe()
		go func() {
			_, _ = io.ReadFull(server, make([]byte, len(data)))
			_, _ = server.Write(c.send)
			server.Close()
		}()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		p, answered, err := roundTrip(ctx, client, data, 3, request)
		cancel()
		client.Close()
		if answered != c.answered || (err == nil) != c.ok || (c.ok && p.code != codeAccessReject) {
			t.Fatal(name, answered, err)
		}
	}
}

func TestConnectionPoolNeverGrowsPastTheSlots(t *testing.T) {
	a := &Authenticator{idle: make(chan net.Conn, 1)}
	kept, keptPeer := net.Pipe()
	extra, extraPeer := net.Pipe()
	defer keptPeer.Close()
	defer extraPeer.Close()
	a.release(kept)
	a.release(extra)
	if _, err := extra.Write([]byte{1}); err == nil {
		t.Fatal("a connection beyond the pool stayed open")
	}
	conn, reused, err := a.connection(context.Background(), false)
	if err != nil || !reused || conn != kept {
		t.Fatal("pooled connection not reused", reused, err)
	}
	go func() { _, _ = io.ReadFull(keptPeer, make([]byte, 1)) }()
	if _, err = conn.Write([]byte{1}); err != nil {
		t.Fatal("the pooled connection kept a deadline or was closed:", err)
	}
}

func TestChallengeRoundsAreBounded(t *testing.T) {
	question := &packet{code: codeAccessChallenge, attributes: []attribute{{attrState, []byte("s1")}, {attrReplyMessage, []byte("code?")}}}
	for round := 0; round < maxRounds-1; round++ {
		if state, err := nextQuestion(question, round); err != nil || string(state) != "s1" {
			t.Fatal(round, state, err)
		}
	}
	if _, err := nextQuestion(question, maxRounds-1); !errors.Is(err, ErrInvalidCredentials) {
		t.Fatal("a server could keep asking:", err)
	}
	for name, p := range map[string]*packet{
		"no state":   {code: codeAccessChallenge},
		"two states": {code: codeAccessChallenge, attributes: []attribute{{attrState, []byte("a")}, {attrState, []byte("b")}}},
	} {
		if _, err := nextQuestion(p, 0); !errors.Is(err, ErrServer) {
			t.Fatal("accepted", name)
		}
	}
}

package as2

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

func TestCaptureMDNPreservesBodyAndBoundsTheAddedHeader(t *testing.T) {
	const typ = "multipart/signed; boundary=fixture"
	body := []byte("peer fixture\x00\xff\r\n")
	capture, err := CaptureMDN(typ, body)
	if err != nil {
		t.Fatal(err)
	}
	gotType, gotBody, err := signedCapture(capture)
	if err != nil || gotType != typ || !bytes.Equal(gotBody, body) {
		t.Fatal("MIME framing changed the response body or type", err)
	}
	for _, test := range []struct {
		typ  string
		body []byte
	}{
		{typ + "\r\nX-Forged: peer", body},
		{typ + "\x00", body},
		{strings.Repeat("A", (4<<10)-len("Content-Type: ")+1), body},
		{typ, nil},
		{typ, make([]byte, MaxSignedMDN+1)},
	} {
		if data, err := CaptureMDN(test.typ, test.body); len(data) != 0 || !errors.Is(err, ErrSignedMDN) {
			t.Fatal("invalid response framing produced a capture")
		}
	}
}
